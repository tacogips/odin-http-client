module verdict {
  type Peer = {
    op: str, mode: str, tick: int, cutoff: int, due: int,
    wire: int, prompt: int, sent: int, paced: int,
    stage: str, terminal: str, phase: str,
    dispatch: int, offset: int, count: int, result: str,
    sleepBudget: int, writePolls: int, writeReady: bool,
    sendCalls: int, closureReads: int
  }
  var p: Peer
  action init = p' = {
    op: "init", mode: "", tick: 0, cutoff: 0, due: 0,
    wire: 0, prompt: 0, sent: 0, paced: 0,
    stage: "", terminal: "", phase: "",
    dispatch: 0, offset: 0, count: 0, result: "",
    sleepBudget: 0, writePolls: 0, writeReady: false,
    sendCalls: 0, closureReads: 0
  }
  val mandatoryDone = p.sent >= p.prompt and p.paced >= 2
  val canReceive = p.stage == "receive" and p.terminal == ""
  val peerOK = if (p.stage == "hold") p.terminal == "held"
    else mandatoryDone and Set("eof", "reset").contains(p.terminal)
  val expectedPhase = if (p.mode == "uploadStall") "Send"
    else if (p.mode == "trailer") "Body" else "Head"
  val accepted = peerOK and p.phase == expectedPhase

  action start(mode: str, cutoff: int, wire: int): bool = all {
    p.mode == "", cutoff > 0,
    Set("headStall", "uploadStall", "head", "trailer").contains(mode),
    val stall = Set("headStall", "uploadStall").contains(mode)
    val prompt = if (stall) 0 else if (mode == "head") 1 else 56
    val sent = if (mode == "head") 1 else if (mode == "trailer") 51 else 0
    val due = if (mode == "headStall") 800
      else if (mode == "uploadStall") 1500 else if (mode == "head") 30 else 0
    all {
      if (stall) wire == 0 else wire >= prompt + 2,
      p' = p.with("op", "start").with("mode", mode).with("cutoff", cutoff)
        .with("due", due).with("wire", wire).with("prompt", prompt)
        .with("sent", sent).with("stage", if (stall) "hold" else "send")
    }
  }
  action wake(t: int): bool = all {
    p.stage == "hold", p.terminal == "", t >= p.tick,
    p' = p.with("op", "wake").with("tick", t)
      .with("terminal", if (t >= p.cutoff) "failed" else if (t >= p.due) "held" else "")
  }
  val pacingPending = p.stage == "send" and p.terminal == ""
    and p.tick < p.due and p.tick < p.cutoff and not(p.writeReady)
  val nextSleep = if (pacingPending) {
    val toDue = p.due - p.tick
    val toCutoff = p.cutoff - p.tick
    if (toDue < toCutoff) toDue else toCutoff
  } else 0
  action pacingWake(t: int): bool = all {
    pacingPending, t >= p.tick,
    p' = p.with("op", "pacingWake").with("tick", t).with("sleepBudget", nextSleep)
      .with("terminal", if (t >= p.cutoff) "failed" else "")
  }
  action matchingWritePoll(t: int): bool = all {
    p.stage == "send", p.terminal == "", not(p.writeReady),
    p.tick >= p.due, t >= p.tick, t < p.cutoff,
    p' = p.with("op", "matchingWritePoll").with("tick", t)
      .with("writePolls", p.writePolls + 1).with("writeReady", true)
  }
  action send(offset: int, dispatch: int, finish: int, count: int, result: str): bool = all {
    p.stage == "send", p.terminal == "", p.writeReady, offset == p.sent, offset < p.wire,
    dispatch >= p.tick, dispatch >= p.due, dispatch < p.cutoff, finish >= dispatch,
    Set("data", "eintr", "again", "epipe", "reset", "zero", "error").contains(result),
    val pacing = offset >= p.prompt
    val maxCount = if (pacing) 1 else p.prompt - offset
    val timely = finish < p.cutoff
    val paceProgress = timely and pacing and result == "data"
    val written = offset + count
    val nextStage = if (timely and (
      (mandatoryDone and result == "epipe") or
      (result == "data" and written == p.wire)
    )) "receive" else "send"
    val outcome = if (not(timely)) "failed"
      else if (mandatoryDone and result == "reset") "reset"
      else if (nextStage == "receive" or Set("data", "eintr", "again").contains(result)) ""
      else "failed"
    all {
      if (result == "data") 0 < count and count <= maxCount else count == 0,
      p' = p.with("op", "send").with("tick", finish).with("dispatch", dispatch)
        .with("offset", offset).with("count", count).with("result", result)
        .with("writeReady", false).with("sendCalls", p.sendCalls + 1).with("sent", written)
        .with("stage", nextStage).with("terminal", outcome)
        .with("paced", p.paced + (if (paceProgress) 1 else 0))
        .with("due", if (timely and result == "data" and written >= p.prompt and written < p.wire)
          finish + 30 else p.due)
    }
  }
  action closureRecv(dispatch: int, finish: int, result: str): bool = all {
    canReceive, p.terminal == "", dispatch >= p.tick, dispatch < p.cutoff, finish >= dispatch,
    Set("eof", "reset", "eintr", "again", "data", "error").contains(result),
    val outcome = if (finish >= p.cutoff) "failed"
      else if (Set("eintr", "again").contains(result)) ""
      else if (Set("eof", "reset").contains(result)) result else "failed"
    p' = p.with("op", "closureRecv").with("dispatch", dispatch).with("tick", finish)
      .with("result", result).with("closureReads", p.closureReads + 1).with("terminal", outcome)
  }
  action client(phase: str): bool = all {
    p.phase == "", Set("Head", "Send", "Body").contains(phase),
    p' = p.with("op", "client").with("phase", phase)
  }

  run headHoldTest = init.then(start("headStall", 5000, 0)).then(client("Head"))
    .then(wake(400)).expect(not(accepted)).then(wake(800)).expect(accepted)
  run uploadHoldTest = init.then(start("uploadStall", 5000, 0)).then(wake(1500))
    .then(client("Send")).expect(accepted)
  run lateHeadHoldTest = init.then(start("headStall", 800, 0)).then(wake(800))
    .then(client("Head")).expect(not(accepted) and p.terminal == "failed")
  run lateUploadHoldTest = init.then(start("uploadStall", 1500, 0)).then(wake(1500))
    .then(client("Send")).expect(not(accepted) and p.terminal == "failed")
  run wrongHeadPhaseTest = init.then(start("headStall", 5000, 0)).then(wake(800))
    .then(client("Send")).expect(peerOK and not(accepted))
  run wrongUploadPhaseTest = init.then(start("uploadStall", 5000, 0)).then(wake(1500))
    .then(client("Head")).expect(peerOK and not(accepted))
  val failedWithoutRead = not(accepted) and not(canReceive)
    and p.terminal == "failed" and p.closureReads == 0
  run headFirstByteOnlyTest = init.then(start("head", 5000, 149))
    .then(pacingWake(30)).then(matchingWritePoll(300))
    .then(send(1, 300, 300, 0, "epipe")).then(client("Head"))
    .expect(failedWithoutRead and p.sent == 1 and p.paced == 0 and p.sendCalls == 1)
  run headOnePacedByteTest = init.then(start("head", 5000, 149))
    .then(pacingWake(30)).then(matchingWritePoll(30))
    .then(send(1, 30, 30, 1, "data")).then(pacingWake(60)).then(matchingWritePoll(300))
    .then(send(2, 300, 300, 0, "reset")).then(client("Head"))
    .expect(failedWithoutRead and p.sent == 2 and p.paced == 1 and p.sendCalls == 2)
  run headPacedTest = init.then(start("head", 5000, 149)).then(pacingWake(30)).then(matchingWritePoll(30))
    .then(send(1, 30, 31, 0, "eintr"))
    .expect(p.sent == 1 and p.paced == 0 and p.due == 30)
    .then(matchingWritePoll(31))
    .then(send(1, 31, 32, 1, "data")).expect(p.due == 62)
    .then(pacingWake(62)).then(matchingWritePoll(62))
    .then(send(2, 62, 62, 1, "data")).then(client("Head"))
    .expect(not(accepted) and not(canReceive) and p.sent == 3)
    .then(pacingWake(92)).then(matchingWritePoll(300))
    .then(send(3, 300, 300, 0, "epipe"))
    .expect(not(accepted) and canReceive and p.sent == 3 and p.closureReads == 0)
    .then(closureRecv(301, 301, "again")).expect(not(accepted) and canReceive)
    .then(closureRecv(302, 302, "eof")).expect(accepted and p.sendCalls == 4 and p.closureReads == 2)
  run headRetrySuccessTest = init.then(start("head", 5000, 149))
    .then(pacingWake(30)).then(matchingWritePoll(30))
    .then(send(1, 30, 30, 0, "eintr"))
    .expect(p.sent == 1 and p.due == 30 and not(p.writeReady))
    .then(matchingWritePoll(31)).then(send(1, 31, 31, 0, "again"))
    .expect(p.sent == 1 and p.due == 30 and not(p.writeReady))
    .then(matchingWritePoll(32)).then(send(1, 32, 32, 1, "data"))
    .expect(p.sent == 2 and p.due == 62 and p.writePolls == 3 and p.sendCalls == 3)
    .then(pacingWake(62)).then(matchingWritePoll(200))
    .then(send(2, 200, 200, 1, "data")).then(client("Head"))
    .then(pacingWake(230)).then(matchingWritePoll(230))
    .then(send(3, 230, 230, 0, "epipe"))
    .then(closureRecv(231, 231, "eof")).expect(accepted)
  run trailerRetrySuccessTest = init.then(start("trailer", 5000, 160))
    .then(matchingWritePoll(1)).then(send(51, 1, 1, 5, "data"))
    .then(pacingWake(31)).then(matchingWritePoll(31))
    .then(send(56, 31, 31, 0, "eintr"))
    .expect(p.sent == 56 and p.due == 31 and not(p.writeReady))
    .then(matchingWritePoll(32)).then(send(56, 32, 32, 0, "again"))
    .expect(p.sent == 56 and p.due == 31 and not(p.writeReady))
    .then(matchingWritePoll(33)).then(send(56, 33, 33, 1, "data"))
    .expect(p.sent == 57 and p.due == 63 and p.writePolls == 4 and p.sendCalls == 4)
    .then(pacingWake(63)).then(matchingWritePoll(200))
    .then(send(57, 200, 200, 1, "data")).then(client("Body"))
    .then(pacingWake(230)).then(matchingWritePoll(230))
    .then(send(58, 230, 230, 0, "epipe"))
    .then(closureRecv(231, 231, "eof")).expect(accepted)
  run trailerAOnlyTest = init.then(start("trailer", 5000, 160))
    .then(matchingWritePoll(200))
    .then(send(51, 200, 200, 0, "reset")).then(client("Body"))
    .expect(failedWithoutRead and p.sent == 51 and p.paced == 0 and p.sendCalls == 1)
  run trailerZeroOnlyTest = init.then(start("trailer", 5000, 160))
    .then(matchingWritePoll(1))
    .then(send(51, 1, 1, 5, "data")).then(pacingWake(31)).then(matchingWritePoll(200))
    .then(send(56, 200, 200, 0, "epipe")).then(client("Body"))
    .expect(failedWithoutRead and p.sent == 56 and p.paced == 0 and p.sendCalls == 2)
  run trailerOnePacedByteTest = init.then(start("trailer", 5000, 160))
    .then(matchingWritePoll(1))
    .then(send(51, 1, 1, 5, "data")).then(pacingWake(31)).then(matchingWritePoll(31))
    .then(send(56, 31, 31, 1, "data"))
    .then(pacingWake(61)).then(matchingWritePoll(200))
    .then(send(57, 200, 200, 0, "epipe")).then(client("Body"))
    .expect(failedWithoutRead and p.sent == 57 and p.paced == 1 and p.sendCalls == 3)
  run trailerPacedTest = init.then(start("trailer", 5000, 160))
    .then(matchingWritePoll(1))
    .then(send(51, 1, 1, 5, "data")).then(pacingWake(31)).then(matchingWritePoll(31))
    .then(send(56, 31, 32, 1, "data"))
    .then(pacingWake(62)).then(matchingWritePoll(62))
    .then(send(57, 62, 62, 1, "data")).then(client("Body"))
    .expect(not(accepted) and not(canReceive) and p.sent == 58)
    .then(pacingWake(92)).then(matchingWritePoll(200))
    .then(send(58, 200, 200, 0, "epipe"))
    .expect(not(accepted) and canReceive and p.sent == 58 and p.closureReads == 0)
    .then(closureRecv(201, 201, "eof")).expect(accepted and p.sendCalls == 4 and p.closureReads == 1)
  run exhaustedWireTest = init.then(start("head", 5000, 3))
    .then(pacingWake(30)).then(matchingWritePoll(30))
    .then(send(1, 30, 30, 1, "data")).expect(not(canReceive))
    .then(pacingWake(60)).then(matchingWritePoll(60))
    .then(send(2, 60, 60, 1, "data")).then(client("Head"))
    .expect(canReceive and not(accepted) and p.sent == p.wire and p.closureReads == 0)
    .then(closureRecv(300, 300, "eof")).expect(accepted and p.sendCalls == 2 and p.closureReads == 1)
  run optionalResetTest = init.then(start("head", 5000, 149))
    .then(pacingWake(30)).then(matchingWritePoll(30))
    .then(send(1, 30, 30, 1, "data")).then(pacingWake(60)).then(matchingWritePoll(60))
    .then(send(2, 60, 60, 1, "data"))
    .then(pacingWake(90)).then(matchingWritePoll(300))
    .then(send(3, 300, 300, 0, "reset")).then(client("Head"))
    .expect(accepted and not(canReceive) and p.sent == 3 and p.closureReads == 0)
  run lateBrokenPipeTest = init.then(start("head", 301, 149))
    .then(pacingWake(30)).then(matchingWritePoll(30))
    .then(send(1, 30, 30, 1, "data")).then(pacingWake(60)).then(matchingWritePoll(60))
    .then(send(2, 60, 60, 1, "data"))
    .then(pacingWake(90)).then(matchingWritePoll(300))
    .then(send(3, 300, 301, 0, "epipe")).then(client("Head"))
    .expect(failedWithoutRead and p.sent == 3)
  run lateEOFTest = init.then(start("head", 301, 3))
    .then(pacingWake(30)).then(matchingWritePoll(30))
    .then(send(1, 30, 30, 1, "data")).then(pacingWake(60)).then(matchingWritePoll(60))
    .then(send(2, 60, 60, 1, "data"))
    .then(closureRecv(300, 301, "eof")).then(client("Head"))
    .expect(not(accepted) and p.terminal == "failed" and p.closureReads == 1)
  val noPacedIO = p.sent == 1 and p.due == 30 and p.paced == 0
    and p.writePolls == 0 and not(p.writeReady) and p.sendCalls == 0 and p.closureReads == 0
  run shortPacingWakeTest = init.then(start("head", 5000, 149)).then(pacingWake(29))
    .expect(pacingPending and p.tick == 29 and p.sleepBudget == 30 and nextSleep == 1 and noPacedIO)
    .then(pacingWake(30))
    .expect(p.terminal == "" and p.tick == 30 and p.sleepBudget == 1 and nextSleep == 0 and noPacedIO)
    .then(matchingWritePoll(30)).expect(p.writeReady and p.writePolls == 1 and p.sendCalls == 0)
    .then(send(1, 30, 30, 1, "data"))
    .expect(p.sent == 2 and p.paced == 1 and p.due == 60 and p.terminal == ""
      and p.writePolls == 1 and not(p.writeReady) and p.sendCalls == 1 and p.closureReads == 0)
  run pacingCutoffEqualityTest = init.then(start("head", 30, 149)).then(pacingWake(29))
    .expect(pacingPending and nextSleep == 1 and noPacedIO)
    .then(pacingWake(30))
    .expect(failedWithoutRead and p.tick == p.cutoff and p.sleepBudget == 1
      and nextSleep == 0 and noPacedIO)
  run latePacedByteTest = init.then(start("trailer", 70, 160)).then(matchingWritePoll(1))
    .then(send(51, 1, 1, 5, "data"))
    .then(pacingWake(31)).then(matchingWritePoll(31))
    .then(send(56, 31, 31, 1, "data")).then(pacingWake(61)).then(matchingWritePoll(61))
    .then(send(57, 61, 70, 1, "data"))
    .expect(failedWithoutRead and p.sent == 58 and p.paced == 1)
}

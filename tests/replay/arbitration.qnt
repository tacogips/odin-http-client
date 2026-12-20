module arbitration {
  type Guard = {
    op: str, tick: int, active: int, watch: int, due: bool,
    saved: int, requested: int, claims: int, published: bool, shutdowns: int,
    pending: bool, limit: int, sampled: int, admitted: bool,
    compared: int, won: bool,
    handoff: str, stage: int, timeoutPhase: str, cleanups: int, http: int
  }
  var g: Guard
  action init = g' = {
    op: "init", tick: 9, active: 10, watch: -1, due: false,
    saved: -1, requested: -1, claims: 0, published: false, shutdowns: 0,
    pending: false, limit: 0, sampled: 0, admitted: false,
    compared: -1, won: false,
    handoff: "", stage: 0, timeoutPhase: "", cleanups: 0, http: 0
  }
  action startHandoff(phase: str): bool = all {
    g.op == "init", Set("Dial", "Handshake").contains(phase),
    g' = g.with("op", "startHandoff").with("handoff", phase).with("stage", 1)
  }
  action advance(t: int): bool = all {
    t > g.tick, g' = g.with("op", "advance").with("tick", t)
  }
  action snapshot = all {
    g.active >= 0, not(g.due),
    g' = g.with("op", "snapshot").with("watch", g.active)
  }
  action sampleDue = all {
    g.watch >= 0, not(g.due), g.tick >= g.watch,
    g' = g.with("op", "sampleDue").with("due", true)
  }
  action beginArm(d: int): bool = all {
    g.requested == -1, not(g.pending), d >= 0,
    g.stage == 0 or (g.stage == 2 and d == 19),
    g' = g.with("op", "beginArm").with("saved", g.active).with("requested", d)
  }
  action armCAS = all {
    g.requested >= 0,
    val win = g.saved >= 0 and g.active == g.saved
    g' = g.with("op", "armCAS").with("compared", g.active).with("won", win)
      .with("active", if (win) g.requested else g.active).with("requested", -1)
      .with("stage", if (g.stage == 2) 3 else g.stage)
  }
  action claimCAS = all {
    g.due,
    val win = g.active == g.watch
    g' = g.with("op", "claimCAS").with("compared", g.active).with("won", win)
      .with("active", if (win) -1 else g.active)
      .with("claims", if (win) g.claims + 1 else g.claims).with("due", false)
  }
  action publish = all {
    g.active == -1, not(g.published),
    g' = g.with("op", "publish").with("published", true)
  }
  action shutdown = all {
    g.published, g.shutdowns == 0,
    g' = g.with("op", "shutdown").with("shutdowns", g.shutdowns + 1)
  }
  action sampleAdmission(d: int): bool = all {
    not(g.pending), g.requested == -1,
    g.stage == 0 or ((g.stage == 1 or g.stage == 3) and d == 10),
    g' = g.with("op", "sampleAdmission").with("limit", d)
      .with("sampled", g.tick).with("pending", true)
  }
  action observeClaim = all {
    g.pending,
    val ok = g.sampled < g.limit and g.active >= 0
    val rejected = g.stage != 0 and not(ok)
    val nextStage = if (rejected) 5 else
      if (g.stage == 1) 2 else if (g.stage == 3) 4 else g.stage
    g' = g.with("op", "observeClaim").with("pending", false)
      .with("admitted", ok).with("stage", nextStage)
      .with("timeoutPhase", if (rejected) g.handoff else g.timeoutPhase)
      .with("cleanups", if (rejected) g.cleanups + 1 else g.cleanups)
  }
  action httpDispatch = all {
    g.stage == 4, g.http == 0, g.tick < 19, g.active >= 0,
    g' = g.with("op", "httpDispatch").with("http", 1)
  }
  action step = any {
    startHandoff("Dial"), startHandoff("Handshake"), httpDispatch,
    advance(10), advance(11), advance(19), snapshot, sampleDue, beginArm(10), beginArm(19),
    armCAS, claimCAS, publish, shutdown, sampleAdmission(10), sampleAdmission(19),
    observeClaim
  }
  val safe = all {
    g.claims == (if (g.active == -1) 1 else 0),
    g.published implies g.claims == 1,
    g.shutdowns <= 1,
    (g.shutdowns == 1) implies g.published,
    (g.op == "claimCAS" and g.compared != g.watch) implies
      (not(g.won) and g.active == g.compared),
    (g.op == "armCAS" and (g.saved < 0 or g.compared != g.saved)) implies
      (not(g.won) and g.active == g.compared),
    (g.op == "observeClaim") implies
      (g.admitted == (g.sampled < g.limit and g.claims == 0)),
    (g.stage == 4) implies (g.admitted and g.sampled < 10 and g.cleanups == 0),
    (g.stage == 5) implies
      (not(g.admitted) and g.timeoutPhase == g.handoff and g.cleanups == 1 and g.http == 0),
    (g.http > 0) implies g.stage == 4
  }
  run renewalWinsTest = init.then(snapshot).then(beginArm(19)).then(armCAS)
    .expect(g.won and g.active == 19).then(advance(10)).then(sampleDue)
    .then(claimCAS).expect(safe and not(g.won) and g.active == 19)
    .then(snapshot).then(advance(19)).then(sampleDue).then(claimCAS)
    .expect(safe and g.won and g.active == -1)
  run dueThenRenewalTest = init.then(snapshot).then(beginArm(19))
    .then(advance(10)).then(sampleDue).then(armCAS).then(claimCAS)
    .expect(safe and not(g.won) and g.active == 19)
  run claimWinsTest = init.then(snapshot).then(beginArm(19))
    .then(advance(10)).then(sampleDue).then(claimCAS)
    .expect(safe and g.won and not(g.published))
    .then(armCAS).expect(safe and not(g.won) and not(g.published))
    .then(beginArm(19)).then(armCAS).expect(safe and not(g.won))
    .then(publish).then(shutdown).expect(safe and g.shutdowns == 1)
  run claimBeforeObservationTest = init.then(snapshot).then(sampleAdmission(10))
    .then(advance(10)).then(sampleDue).then(claimCAS).then(observeClaim)
    .expect(safe and not(g.admitted) and not(g.published))
  run equalArmTest = init.then(snapshot).then(beginArm(10)).then(armCAS)
    .expect(g.won and g.active == 10).then(advance(10)).then(sampleDue)
    .then(claimCAS).expect(safe and g.won and g.active == -1)
  run timelyAdmissionTest = init.then(sampleAdmission(10)).then(observeClaim)
    .expect(safe and g.admitted)
  run equalityAdmissionTest = init.then(advance(10)).then(sampleAdmission(10))
    .then(observeClaim).expect(safe and not(g.admitted) and g.claims == 0)
  def rejectedHandoff(phase: str): bool =
    safe and g.stage == 5 and g.timeoutPhase == phase and g.cleanups == 1 and g.http == 0
  run plainEqualityTest = init.then(startHandoff("Dial")).then(sampleAdmission(10))
    .then(observeClaim).then(beginArm(19)).then(advance(10)).then(armCAS)
    .then(sampleAdmission(10)).then(observeClaim).expect(rejectedHandoff("Dial") and g.active == 19 and g.claims == 0)
  run plainLateTest = init.then(startHandoff("Dial")).then(sampleAdmission(10))
    .then(observeClaim).then(beginArm(19)).then(advance(11)).then(armCAS)
    .then(sampleAdmission(10)).then(observeClaim).expect(rejectedHandoff("Dial") and g.active == 19 and g.claims == 0)
  run tlsEqualityTest = init.then(startHandoff("Handshake")).then(sampleAdmission(10))
    .then(observeClaim).then(beginArm(19)).then(advance(10)).then(armCAS)
    .then(sampleAdmission(10)).then(observeClaim).expect(rejectedHandoff("Handshake") and g.active == 19 and g.claims == 0)
  run tlsLateTest = init.then(startHandoff("Handshake")).then(sampleAdmission(10))
    .then(observeClaim).then(beginArm(19)).then(advance(11)).then(armCAS)
    .then(sampleAdmission(10)).then(observeClaim).expect(rejectedHandoff("Handshake") and g.active == 19 and g.claims == 0)
  run plainTimelyTest = init.then(startHandoff("Dial")).then(sampleAdmission(10))
    .then(observeClaim).then(beginArm(19)).then(armCAS).then(sampleAdmission(10)).then(observeClaim)
    .then(httpDispatch).expect(safe and g.stage == 4 and g.http == 1)
  run tlsTimelyTest = init.then(startHandoff("Handshake")).then(sampleAdmission(10))
    .then(observeClaim).then(beginArm(19)).then(armCAS).then(sampleAdmission(10)).then(observeClaim)
    .then(httpDispatch).expect(safe and g.stage == 4 and g.http == 1)
  run staleConnectClaimTest = init.then(startHandoff("Handshake")).then(snapshot).then(sampleAdmission(10))
    .then(observeClaim).then(beginArm(19))
    .then(advance(10)).then(sampleDue).then(armCAS).then(claimCAS)
    .expect(not(g.won) and g.active == 19).then(sampleAdmission(10)).then(observeClaim)
    .expect(rejectedHandoff("Handshake") and g.claims == 0)
  run postArmClaimTest = init.then(startHandoff("Dial")).then(sampleAdmission(10))
    .then(observeClaim).then(beginArm(19)).then(armCAS).then(sampleAdmission(10))
    .then(snapshot).then(advance(19)).then(sampleDue).then(claimCAS).then(observeClaim)
    .expect(rejectedHandoff("Dial") and g.sampled == 9 and not(g.published))
}

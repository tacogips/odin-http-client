package tls

import libc "core:c"
import "core:net"
import "core:sync"
import "core:sync/chan"
import "core:sys/posix"
import "core:thread"
import "core:time"

// Compiled only in a private copy of the prepared source. The two worker
// procedures use real blocking socket I/O without creating a TLS session.
Close_Probe :: struct {
	socket: ^Socket,
	before_shutdown: proc(rawptr),
	user: rawptr,
	entered, exited, shutdowns, early_exits: u32,
	closes: int,
	fd_before_shutdown, fd_before_close, joined_before_close: bool,
}

test_shutdown :: proc(socket: ^Socket) {
	p := socket.close_probe
	assert(sync.atomic_load(&p.entered) == 2)
	if p.before_shutdown != nil { p.before_shutdown(p.user) }
	sync.atomic_add(&p.shutdowns, 1)
	p.fd_before_shutdown = posix.fcntl(posix.FD(socket.fd), .GETFD) >= 0
	net.shutdown(socket.fd, .Both)
}

test_raw_close :: proc(socket: ^Socket) {
	p := socket.close_probe
	p.closes += 1
	p.fd_before_close = posix.fcntl(posix.FD(socket.fd), .GETFD) >= 0
	p.joined_before_close = socket._state.workers[0] == nil && socket._state.workers[1] == nil
	net.close(socket.fd)
}

close_probe_worker :: proc(p: ^Close_Probe, sender: bool) {
	defer sync.wait_group_done(&p.socket._state.done)
	fd := posix.FD(p.socket.fd)
	byte: u8
	if sender {
		request, ok := chan.recv(p.socket._state.tx_chan)
		if !ok || request.op != .Alert { return }
		assert(request.alert == .Close_Notify)
	}
	sync.atomic_add(&p.entered, 1)
	if sender {
		posix.send(fd, &byte, 1, {.NOSIGNAL})
	} else {
		posix.recv(fd, &byte, 1, {})
	}
	if sync.atomic_load(&p.shutdowns) == 0 { sync.atomic_add(&p.early_exits, 1) }
	sync.atomic_add(&p.exited, 1)
}

Close_Mode :: enum { Blocked, Writable, Already_Shutdown }

close_probe_pair :: proc(mode: Close_Mode) -> [2]posix.FD {
	fds: [2]posix.FD
	assert(posix.socketpair(.UNIX, .STREAM, posix.Protocol(0), &fds) == .OK)
	fd := net.TCP_Socket(fds[0])
	one: libc.int = 1
	assert(posix.setsockopt(fds[0], posix.SOL_SOCKET, posix.Sock_Option(0x1022), &one, size_of(one)) == .OK)
	if mode == .Blocked {
		assert(net.set_blocking(fd, false) == nil)
		bytes: [8192]u8
		fill_started := time.tick_now()
		for {
			assert(time.tick_since(fill_started) < time.Second)
			if posix.send(fds[0], raw_data(bytes[:]), len(bytes), {.NOSIGNAL}) > 0 { continue }
			err := posix.errno()
			if err == .EINTR { continue }
			assert(err == .EAGAIN || err == .EWOULDBLOCK)
			break
		}
		assert(net.set_blocking(fd, true) == nil)
	}
	assert(net.set_option(fd, .Send_Timeout, 5 * time.Second) == nil)
	assert(net.set_option(fd, .Receive_Timeout, 5 * time.Second) == nil)
	switch mode {
	case .Blocked:
	case .Writable: assert(posix.shutdown(fds[1], .WR) == .OK)
	case .Already_Shutdown: assert(posix.shutdown(fds[0], .RDWR) == .OK)
	}
	return fds
}

close_probe_start :: proc(p: ^Close_Probe, socket: ^Socket, fd: net.TCP_Socket) {
	socket.fd = fd
	p.socket = socket
	socket.close_probe = p
	state := &socket._state
	a := context.allocator
	tx, tx_err := chan.create(chan.Chan(Worker_Req), 3, a)
	assert(tx_err == nil)
	tx_resp, tx_resp_err := chan.create(chan.Chan(Worker_Resp), a)
	assert(tx_resp_err == nil)
	rx, rx_err := chan.create(chan.Chan(Worker_Req), a)
	assert(rx_err == nil)
	rx_resp, rx_resp_err := chan.create(chan.Chan(Worker_Resp), a)
	assert(rx_resp_err == nil)
	state.tx_chan, state.tx_resp_chan, state.rx_chan, state.rx_resp_chan = tx, tx_resp, rx, rx_resp
	state.handshaked = true
	sync.wait_group_add(&state.done, 2)
	state.workers[0] = thread.create_and_start_with_data(p, proc(data: rawptr) {
		close_probe_worker((^Close_Probe)(data), true)
	})
	state.workers[1] = thread.create_and_start_with_data(p, proc(data: rawptr) {
		close_probe_worker((^Close_Probe)(data), false)
	})
	for worker in state.workers {
		assert(worker != nil)
	}
}

close_probe_check :: proc(p: ^Close_Probe, mode: Close_Mode, elapsed: time.Duration, fd: posix.FD) {
	assert(elapsed < time.Second)
	assert(p.entered == u32(2))
	assert(p.exited == u32(2))
	if mode == .Blocked {
		assert(elapsed >= 100 * time.Millisecond)
		assert(p.early_exits == u32(0) && p.shutdowns == u32(1))
		assert(p.fd_before_shutdown)
	} else {
		assert(p.early_exits == u32(2) && p.shutdowns == u32(0))
	}
	assert(p.closes == 1)
	assert(p.fd_before_close && p.joined_before_close)
	assert(posix.fcntl(fd, .GETFD) < 0)
}

run_close :: proc(mode: Close_Mode) {
	fds := close_probe_pair(mode)
	defer posix.close(fds[1])
	socket: Socket
	p: Close_Probe
	close_probe_start(&p, &socket, net.TCP_Socket(fds[0]))
	started := time.tick_now()
	close(&socket)
	close_probe_check(&p, mode, time.tick_since(started), fds[0])
	if mode == .Writable {
		assert(net.set_blocking(net.TCP_Socket(fds[1]), false) == nil)
		byte: u8
		assert(posix.recv(fds[1], &byte, 1, {}) == 1)
		assert(posix.recv(fds[1], &byte, 1, {}) == 0)
	}
}

main :: proc() {
	for mode in ([]Close_Mode{.Blocked, .Writable, .Already_Shutdown}) {
		run_close(mode)
	}
}

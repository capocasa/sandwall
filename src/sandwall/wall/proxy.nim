## proxy: the wall's single network egress point.
##
## A threaded HTTP CONNECT + SOCKS5 proxy on 127.0.0.1 that enforces the
## policy's HostList per target and hot-reloads the policy file on mtime
## change. Fenced processes reach the outside world only through here,
## so the fence (chunk 3) can be simple: block everything, permit
## loopback. Compiles on POSIX (poll) and Windows (WSAPoll); the unix
## listener is POSIX-only.
##
## Access control: the listener binds 127.0.0.1 only, never 0.0.0.0, and
## there is no authentication. Loopback binding IS the access control -
## any local process may use the proxy, by design; the confinement lives
## on the sandboxed side, which cannot reach anywhere else.
##
## The allow decision is purely string-based on the name the client
## requested (see hosts.nim). DNS resolution happens here, after the
## allow decision, via the OS resolver. Denies are logged to stderr;
## allows are silent unless `verbose` is set.

import std/[locks, nativesockets, net, os, strutils, syncio, times]
when defined(posix):
  import std/posix
else:
  import winlean except Socket

import ../rules
import ./hosts
from ./wfp import FirstProxyPort, LastProxyPort
import ./sockshim

type
  ClientArg = ref object
    ## Handoff to a per-connection worker thread. A ref (GC heap), not
    ## allocShared: nim refs are thread-safe to pass between threads as
    ## long as only one thread owns it at a time, which is exactly the
    ## accept -> worker handoff here. (allocShared'd memory holding a
    ## ptr back into ProxyShared is fine too, but ref is simpler.)
    sh: ptr ProxyShared
    fd: SocketHandle

  ProxyShared = object
    ## Everything the accept/client threads need, heap-allocated and
    ## shared. `list` holds the allowlist under `lock`; `listMtime` is
    ## written only by the accept thread.
    lock: Lock
    list: HostList
    listMtime: float
    policyPath: string
    projectDir: string
    verbose: bool
    listeners: seq[SocketHandle]  ## tcp listener, then optional unix socket
    running: bool

  ProxyCtx = ref object
    ## Must stay a GC ref rooted from WallProxy.acceptCtx. Storing only
    ## an untraced pointer (allocShared + cast) lets ORC collect the
    ## strings/seqs inside `sh` while the accept thread still uses them:
    ## that is the interactive SIGSEGV after a fenced curl on Windows.
    sh: ProxyShared
    acceptThread: Thread[ptr ProxyShared]

  WallProxy* = object
    sock: Socket              ## listener on 127.0.0.1
    acceptCtx: ProxyCtx       ## GC-rooted accept/client state
    port*: uint16             ## actual bound port
    policyPath*: string       ## file to reload on mtime change
    projectDir*: string       ## for relative policy targets
    verbose*: bool

const
  handshakeTimeout = 30_000   ## ms to read the initial request
  upstreamTimeout = 15_000    ## ms to connect+read the upstream
  spliceBuf = 64 * 1024

# ------------------------------------------------------------- policy

proc loadList(sh: var ProxyShared) =
  ## Load (or reload) the allowlist from the policy file.
  let hosts = loadPolicy(sh.policyPath, sh.projectDir).resolve().hosts
  let l = hosts.toHostList()
  withLock sh.lock:
    sh.list = l
  sh.listMtime =
    if fileExists(sh.policyPath):
      getLastModificationTime(sh.policyPath).toUnixFloat()
    else: 0.0

proc maybeReload(sh: var ProxyShared) =
  ## Called before each accept: one stat per connection, reload on
  ## mtime change. Cheap enough to keep the proxy always current.
  let m = if fileExists(sh.policyPath):
            getLastModificationTime(sh.policyPath).toUnixFloat()
          else: 0.0
  if m != sh.listMtime: sh.loadList()

proc allowed(sh: var ProxyShared; host: string; port: uint16): bool =
  withLock sh.lock:
    result = sh.list.allows(host, port)
  if not result:
    stderr.writeLine("sandwall proxy: DENY " & host & ":" & $port)
  elif sh.verbose:
    stderr.writeLine("sandwall proxy: allow " & host & ":" & $port)

# ---------------------------------------------------------- raw fds
# After the handshake everything runs on unbuffered fds under poll();
# using net.Socket's buffered reads would hide already-buffered bytes
# from poll.

proc recvFd(fd: SocketHandle; buf: pointer; len: int; timeoutMs = -1): int =
  ## Blocking read of exactly `len` bytes with an optional overall
  ## millisecond timeout via poll. SOCKS5 greeting/request fields are
  ## fixed-size and the peer may split them across packets (the unix
  ## bridge splices whatever chunks the TCP side delivered), so a
  ## single short recv must not truncate the message. Returns -1 on
  ## error/EOF-before-complete, `len` on success.
  var off = 0
  let deadline = if timeoutMs >= 0: epochTime() + timeoutMs / 1000
                 else: 0.0
  while off < len:
    if timeoutMs >= 0:
      let remain = int((deadline - epochTime()) * 1000)
      if remain <= 0: return -1
      when defined(posix):
        var pfd = TPollfd(fd: fd.cint, events: POLLIN)
        let r = poll(addr pfd, 1, remain.cint)
        if r <= 0: return -1
        if (pfd.revents and (POLLERR or POLLNVAL)) != 0: return -1
        if (pfd.revents and POLLIN) == 0: return -1  # HUP without data
      else:
        var pfd = TPollfdW(fd: fd, events: POLLIN_W)
        let r = pollW(addr pfd, 1, remain.cint)
        if r <= 0: return -1
        if (pfd.revents and (POLLERR_W or POLLNVAL_W)) != 0: return -1
        if (pfd.revents and POLLIN_W) == 0: return -1
    when defined(posix):
      let n = posix.recv(fd, cast[pointer](cast[int](buf) + off),
                         (len - off).cint, 0'i32).int
    else:
      let n = wsaRecv(fd, cast[pointer](cast[int](buf) + off),
                      (len - off).cint, 0).int
    if n <= 0: return -1
    off.inc n
  len

proc sendFd(fd: SocketHandle; data: string): bool =
  ## Write all of `data`, ignoring SIGPIPE.
  if data.len == 0: return true
  sendAll(fd, addr data[0], data.len)

proc dialUp(host: string; port: uint16): SocketHandle =
  ## Resolve and connect to `host:port` with a single overall timeout.
  ## DNS resolution happens here, after the allow decision, via the OS
  ## resolver. Returns osInvalidSocket on failure.
  var aiList: ptr AddrInfo
  let portStr = $port
  if getaddrinfo(host, portStr.cstring, nil, aiList) != 0:
    return osInvalidSocket
  defer: freeAddrInfo(aiList)
  let deadline = epochTime() + upstreamTimeout / 1000
  var it = aiList
  while it != nil:
    when defined(posix):
      let fd = posix.socket(it.ai_family, it.ai_socktype, it.ai_protocol)
    else:
      let fd = wsaSocket(it.ai_family, it.ai_socktype, it.ai_protocol)
    if fd != osInvalidSocket:
      when defined(posix):
        let nb = fcntl(fd, F_GETFL, 0)
        if nb >= 0:
          discard fcntl(fd, F_SETFL, nb or O_NONBLOCK)
          if posix.connect(fd, it.ai_addr, it.ai_addrlen) < 0:
            let err = osLastError().cint
            if err == EINPROGRESS:
              let remain = int((deadline - epochTime()) * 1000)
              if remain > 0:
                var pfd = TPollfd(fd: fd.cint, events: POLLOUT)
                if poll(addr pfd, 1, remain.cint) > 0 and
                   (pfd.revents and POLLOUT) != 0:
                  var soerr: cint
                  var slen = SockLen(sizeof(soerr))
                  if getsockopt(fd, SOL_SOCKET, SO_ERROR, addr soerr,
                                addr slen) == 0 and soerr == 0:
                    discard fcntl(fd, F_SETFL, nb)  # back to blocking
                    return fd
            elif err == EINTR:
              discard fcntl(fd, F_SETFL, nb)
              return fd
        discard posix.close(fd)
      else:
        var nbMode: culong = 1
        if wsaIoctl(fd, FIONBIO_W, addr nbMode) == 0:
          if wsaConnect(fd, it.ai_addr, it.ai_addrlen.cint) < 0:
            let err = osLastError().cint
            if err == WSAEWOULDBLOCK:
              let remain = int((deadline - epochTime()) * 1000)
              if remain > 0:
                var pfd = TPollfdW(fd: fd, events: POLLOUT_W)
                if pollW(addr pfd, 1, remain.cint) > 0 and
                   (pfd.revents and POLLOUT_W) != 0:
                  var soerr: cint
                  var slen = SockLen(sizeof(soerr))
                  if getsockopt(fd, SOL_SOCKET, SO_ERROR, addr soerr,
                                addr slen) == 0 and soerr == 0:
                    nbMode = 0
                    discard wsaIoctl(fd, FIONBIO_W, addr nbMode)
                    return fd
            elif err == WSAEINTR:
              nbMode = 0
              discard wsaIoctl(fd, FIONBIO_W, addr nbMode)
              return fd
        sockshim.closeSock(fd)
    it = it.ai_next
  osInvalidSocket

# ----------------------------------------------------------- protocols

proc parseHostPort(target: string): tuple[host: string, port: uint16] =
  ## Split `host:port`, tolerating the IPv6 bracket form.
  if target.startsWith("["):
    let c = target.find(']')
    if c < 0 or c + 2 > target.len: raise newException(ValueError, "bad target")
    result.host = target[1 .. c - 1]
    result.port = uint16(parseUInt(target[c + 2 .. ^1]))
  else:
    let c = target.rfind(':')
    if c < 0: raise newException(ValueError, "bad target")
    result.host = target[0 .. c - 1]
    result.port = uint16(parseUInt(target[c .. ^1][1 .. ^1]))

proc readHttpHead(fd: SocketHandle; first: char): string =
  ## Read the request line plus headers up to the blank line.
  ## `first` is the byte already consumed by the protocol peek.
  result = $first
  let deadline = epochTime() + handshakeTimeout / 1000
  var b: array[1, char]
  while true:
    if result.len > 32 * 1024:
      raise newException(ValueError, "header too large")
    let remain = int((deadline - epochTime()) * 1000)
    if remain <= 0 or recvFd(fd, addr b[0], 1, remain) != 1:
      raise newException(ValueError, "header read timeout")
    result.add b[0]
    if result.endsWith("\c\L\c\L") or result.endsWith("\L\L"): return

proc serveConnect(sh: var ProxyShared; fd: SocketHandle; first: char) =
  ## Handle one HTTP request: CONNECT (a tunnel) or any other method
  ## with an absolute-URI target (plain HTTP, forwarded).
  let head = readHttpHead(fd, first)
  let line = head.splitLines()[0]
  let parts = line.splitWhitespace()
  if parts.len < 2:
    discard sendFd(fd, "HTTP/1.1 400 Bad Request\c\L\c\L")
    return
  var host: string
  var port: uint16
  if parts[0] == "CONNECT":
    try:
      (host, port) = parseHostPort(parts[1])
    except ValueError:
      discard sendFd(fd, "HTTP/1.1 400 Bad Request\c\L\c\L")
      return
    if not sh.allowed(host, port):
      discard sendFd(fd, "HTTP/1.1 403 Forbidden\c\L\c\L")
      return
    let up = dialUp(host, port)
    if up == osInvalidSocket:
      discard sendFd(fd, "HTTP/1.1 502 Bad Gateway\c\L\c\L")
      return
    if not sendFd(fd, "HTTP/1.1 200 Connection Established\c\L\c\L"):
      closeSock(up)
      return
    splice(fd, up)
    closeSock(up)
  else:
    # Plain HTTP through the proxy: the request target is an
    # absolute URI (http://host[:port]/path). The allow decision
    # still runs on the requested name; the request line is rewritten
    # to origin form before forwarding so the upstream sees a normal
    # request.
    let uri = parts[1]
    if not uri.toLowerAscii.startsWith("http://"):
      discard sendFd(fd, "HTTP/1.1 400 Bad Request\c\L" &
        "sandwall: absolute http:// URI required\c\L\c\L")
      return
    let authority = uri[7 .. ^1].split('/', 1)[0]
    try:
      (host, port) = parseHostPort(authority)
    except ValueError:
      host = authority
      port = 80
    let path = if uri.len > 7 + authority.len: uri[7 + authority.len .. ^1]
               else: "/"
    if not sh.allowed(host, port):
      discard sendFd(fd, "HTTP/1.1 403 Forbidden\c\L\c\L")
      return
    let up = dialUp(host, port)
    if up == osInvalidSocket:
      discard sendFd(fd, "HTTP/1.1 502 Bad Gateway\c\L\c\L")
      return
    let crlf = head.find("\c\L\c\L") >= 0
    let nl = if crlf: "\c\L" else: "\L"
    let splitAt = if crlf: head.find("\c\L\c\L") else: head.find("\L\L")
    var fwd = parts[0] & " " & path
    if parts.len > 2: fwd.add " " & parts[2]
    fwd.add nl & head[line.len + nl.len ..< splitAt] & nl & nl
    if not sendFd(up, fwd):
      closeSock(up)
      return
    splice(fd, up)
    closeSock(up)

proc ip4String(a: array[4, char]): string =
  $uint8(a[0]) & "." & $uint8(a[1]) & "." & $uint8(a[2]) & "." & $uint8(a[3])

proc ip6String(a: array[16, char]): string =
  when defined(posix):
    var in6: In6Addr
    copyMem(addr in6, unsafeAddr a[0], 16)
    result = newString(64)
    let r = inet_ntop(AF_INET.cint, addr in6, result.cstring, 64)
    if r == nil: raise newException(ValueError, "bad IPv6 address")
    result.setLen(r.len)
  else:
    var buf = newWideCString("", 64)
    let r = inetNtopW(23, unsafeAddr a[0], buf, 64)  # AF_INET6
    if r == nil: raise newException(ValueError, "bad IPv6 address")
    result = $buf

proc socksReply(fd: SocketHandle; code: char) =
  discard sendFd(fd, "\x05" & code & "\x00\x01\x00\x00\x00\x00\x00\x00")

proc serveSocks5(sh: var ProxyShared; fd: SocketHandle; first: char) =
  ## Handle one SOCKS5 session. No authentication (loopback only).
  ## `first` is the version byte already consumed by the protocol peek.
  var head: array[2, char]
  head[0] = first
  if recvFd(fd, addr head[1], 1, handshakeTimeout) != 1:
    raise newException(ValueError, "socks greeting truncated")
  let nmethods = int(head[1])
  var methods = newString(nmethods)
  if nmethods > 0 and
     recvFd(fd, addr methods[0], nmethods, handshakeTimeout) != nmethods:
    raise newException(ValueError, "socks methods truncated")
  if not sendFd(fd, "\x05\x00"): return   # no auth
  var req: array[4, char]
  if recvFd(fd, addr req[0], 4, handshakeTimeout) != 4:
    raise newException(ValueError, "socks request truncated")
  if req[0] != '\x05':
    raise newException(ValueError, "bad socks version")
  if req[1] != '\x01':
    socksReply(fd, '\x07')   # command not supported
    return
  var host: string
  case req[3]
  of '\x01':
    var a: array[4, char]
    if recvFd(fd, addr a[0], 4, handshakeTimeout) != 4:
      raise newException(ValueError, "socks ipv4 truncated")
    host = ip4String(a)
  of '\x03':
    var ln: array[1, char]
    if recvFd(fd, addr ln[0], 1, handshakeTimeout) != 1:
      raise newException(ValueError, "socks domain truncated")
    let n = int(ln[0])
    var d = newString(n)
    if recvFd(fd, addr d[0], n, handshakeTimeout) != n:
      raise newException(ValueError, "socks domain truncated")
    host = d
  of '\x04':
    var a: array[16, char]
    if recvFd(fd, addr a[0], 16, handshakeTimeout) != 16:
      raise newException(ValueError, "socks ipv6 truncated")
    host = ip6String(a)
  else:
    socksReply(fd, '\x08')   # address type not supported
    return
  var pb: array[2, char]
  if recvFd(fd, addr pb[0], 2, handshakeTimeout) != 2:
    raise newException(ValueError, "socks port truncated")
  let port = (uint16(uint8(pb[0])) shl 8) or uint16(uint8(pb[1]))
  if not sh.allowed(host, port):
    socksReply(fd, '\x02')   # not allowed by ruleset
    return
  let up = dialUp(host, port)
  if up == osInvalidSocket:
    socksReply(fd, '\x05')   # connection refused
    return
  if not sendFd(fd, "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"):
    closeSock(up)
    return
  splice(fd, up)
  closeSock(up)

proc serveClient(sh: var ProxyShared; fd: SocketHandle) =
  ## One client connection, already accepted. Peek the first byte to
  ## pick the protocol: 0x05 is SOCKS5, anything else is parsed as an
  ## HTTP request where only CONNECT is accepted.
  try:
    var b: array[1, char]
    if recvFd(fd, addr b[0], 1, handshakeTimeout) != 1: return
    if b[0] == '\x05':
      serveSocks5(sh, fd, b[0])
    else:
      serveConnect(sh, fd, b[0])
  except CatchableError:
    discard
  finally:
    closeSock(fd)

proc clientThread(ca: ClientArg) {.thread.} =
  ## Serve one accepted connection. Thread-per-connection: a kept-alive
  ## tunnel (splice has no idle timeout, deliberately) must not starve
  ## the next CONNECT behind it.
  ca.sh[].serveClient(ca.fd)

proc serveAsync(sh: ptr ProxyShared; fd: SocketHandle) =
  ## Hand an accepted connection to a fresh worker thread. The Thread
  ## object lives on the shared heap, not this frame: the worker
  ## thread's wrapper writes `thrd.core = nil` back through it AFTER
  ## the client has been served, long past this proc's return
  ## (stack-allocated, that write is a use-after-return that crashes
  ## the worker). The handle is then deliberately leaked; it is ~40
  ## bytes per connection on a per-run proxy. Detached, never joined.
  let t = cast[ptr Thread[ClientArg]](allocShared0(sizeof(Thread[ClientArg])))
  try:
    createThread(cast[var Thread[ClientArg]](t), clientThread,
                 ClientArg(sh: sh, fd: fd))
    when defined(posix):
      discard pthread_detach(cast[Pthread](t.sys))
  except ResourceExhaustedError:
    deallocShared(t)
    sh[].serveClient(fd)

proc acceptThread(sh: ptr ProxyShared) {.thread.} =
  while sh.running:
    var listener = osInvalidSocket
    when defined(posix):
      var pfds = newSeq[TPollfd](sh.listeners.len)
      for i, l in sh.listeners:
        pfds[i] = TPollfd(fd: l.cint, events: POLLIN)
      if poll(addr pfds[0], pfds.len.Tnfds, 200) <= 0:
        continue   # timeout or error: re-check sh.running
      for pfd in pfds:
        if (pfd.revents and POLLIN) != 0:
          listener = SocketHandle(pfd.fd)
          break
    else:
      var pfds = newSeq[TPollfdW](sh.listeners.len)
      for i, l in sh.listeners:
        pfds[i] = TPollfdW(fd: l, events: POLLIN_W)
      if pollW(addr pfds[0], pfds.len, 200) <= 0:
        continue
      for pfd in pfds:
        if (pfd.revents and POLLIN_W) != 0:
          listener = pfd.fd
          break
    if listener == osInvalidSocket: continue
    # Ready without O_NONBLOCK: accept must not return EAGAIN because
    # the forked bridge (or the fenced consumer) drained the pending
    # connection first. That is fine - one of the proxy processes got
    # it.
    let fd = when defined(posix): posix.accept(listener, nil, nil)
             else: wsaAccept(listener, nil, nil)
    if fd == osInvalidSocket:
      when defined(posix):
        if osLastError().cint == EINTR: continue
      else:
        if interruptedW(): continue
      if not sh.running: break
      sleep(10)
      continue
    sh[].maybeReload()
    sh.serveAsync(fd)

# ------------------------------------------------------------- public

proc appendLe32Hex(dst: var string; v: uint32) =
  for shift in [0'u32, 8, 16, 24]:
    dst.add toHex((v shr shift) and 0xFF'u32, 2)

proc defaultConnSettingsHex*(server, bypass: string; seq: uint32): string =
  ## Build the WinINET/WinHTTP `Connections\DefaultConnectionSettings`
  ## REG_BINARY blob (version 0x46, flags 0x03 = direct|manual proxy).
  ## Windows 11 crypt32/WinHTTP reads this binary blob, not just the flat
  ## `ProxyEnable`/`ProxyServer` values, so without it schannel CRL/OCSP
  ## fetches bypass the proxy and die CRYPT_E_REVOCATION_OFFLINE.
  result.appendLe32Hex(0x46'u32)
  result.appendLe32Hex(seq)
  result.appendLe32Hex(0x03'u32)
  result.appendLe32Hex(uint32(server.len))
  for ch in server:
    result.add toHex(ord(ch), 2)
  result.appendLe32Hex(uint32(bypass.len))
  for ch in bypass:
    result.add toHex(ord(ch), 2)
  result.add repeat("00", 36)

proc wallProxyRegPreamble*(port: uint16): string =
  ## The `reg.exe` lines a Windows fenced child runs before the user's
  ## own command, publishing the wall proxy as that user's
  ## WinINET/WinHTTP proxy.
  ##
  ## Proxy-unaware TLS stacks need this: schannel (curl.exe, git over
  ## https, PowerShell) hands certificate validation to crypt32, which
  ## fetches CRL/OCSP in its own WinHTTP session and reads only Windows
  ## proxy configuration (`Connections\DefaultConnectionSettings` plus
  ## `ProxyEnable`/`ProxyServer`). `http_proxy` in the environment never
  ## reaches it, so behind a loopback-only fence the fetch dies
  ## CRYPT_E_REVOCATION_OFFLINE and every https tool fails even though
  ## the proxy would allow the host.
  ##
  ## Every `reg.exe` call sets `MSYS_NO_PATHCONV=1` so MSYS2/Git-Bash
  ## leaves `/v`, `/t`, `/d`, `/f` untouched instead of rewriting them
  ## into Windows filesystem paths.
  ##
  ## The write lands in HKCU, a real hive only when the child was
  ## logged on with its profile loaded (rtoken.spawnSandboxed does that
  ## first); on a profileless logon it fails and the run keeps the old
  ## proxy-less behaviour. Failures stay quiet: a missing `reg.exe`
  ## must not fail the user's command, and the proxy env vars still
  ## cover the tools that honour them.
  const key = "'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\" &
              "Internet Settings'"
  const connKey = "'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\" &
                  "Internet Settings\\Connections'"
  const bypass = "<local>"
  let server = "127.0.0.1:" & $port
  let blob = defaultConnSettingsHex(server, bypass, uint32(port))
  result = "MSYS_NO_PATHCONV=1 reg.exe add " & key &
    " /v ProxyEnable /t REG_DWORD /d 1 /f >/dev/null 2>&1; " &
    "MSYS_NO_PATHCONV=1 reg.exe add " & key &
    " /v ProxyServer /t REG_SZ /d '" & server & "' /f >/dev/null 2>&1; " &
    "MSYS_NO_PATHCONV=1 reg.exe add " & key &
    " /v ProxyOverride /t REG_SZ /d '" & bypass & "' /f >/dev/null 2>&1; " &
    "MSYS_NO_PATHCONV=1 reg.exe add " & connKey &
    " /v DefaultConnectionSettings /t REG_BINARY /d " & blob &
    " /f >/dev/null 2>&1; "

when defined(posix):
  proc listenUnix(path: string): SocketHandle =
    ## Bind and listen on the AF_UNIX socket at `path`, replacing a stale
    ## file. Filesystem permissions on the socket are the access control:
    ## a unix listener exists only as the fenced side's bridge target.
    result = posix.socket(AF_UNIX, SOCK_STREAM, 0)
    if result == osInvalidSocket: raiseOSError(osLastError())
    var sa: Sockaddr_un
    sa.sun_family = TSa_Family(AF_UNIX)
    if path.len >= sa.sun_path.len:
      raise newException(ValueError, "sandwall proxy: unix socket path too long: " & path)
    copyMem(addr sa.sun_path[0], cstring(path), path.len + 1)
    removeFile(path)
    if bindSocket(result, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) != 0:
      raiseOSError(osLastError())
    if nativesockets.listen(result) != 0:
      raiseOSError(osLastError())
    # World-writable: a fenced child may run as another uid (Windows fence
    # story aside, uid mapping makes this moot on Linux) and the socket is
    # the sanctioned egress; the policy, not the file mode, is the ACL.
    discard chmod(path, 0o777)

proc startProxyListeners(policyPath, projectDir: string; port: uint16;
                         unixSockPath: string; verbose: bool): WallProxy =
  ## Shared body of the public startWallProxy variants: bind the TCP
  ## loopback listener (plus a unix listener when unixSockPath is set),
  ## load the policy, spawn the accept loop.
  let sock = newSocket(buffered = false)
  sock.setSockOpt(OptReuseAddr, true)
  sock.bindAddr(Port(port), "127.0.0.1")
  sock.listen()
  let p = ProxyCtx(sh: ProxyShared(policyPath: policyPath,
                                   projectDir: projectDir,
                                   verbose: verbose,
                                   running: true))
  p.sh.listeners.add(sock.getFd())
  when defined(posix):
    if unixSockPath.len > 0:
      p.sh.listeners.add(listenUnix(unixSockPath))
  initLock(p.sh.lock)
  p.sh.loadList()
  createThread(p.acceptThread, acceptThread, addr p.sh)
  result.sock = sock
  result.acceptCtx = p
  result.port = uint16(sock.getLocalAddr()[1])
  result.policyPath = policyPath
  result.projectDir = projectDir
  result.verbose = verbose

proc startWallProxy*(policyPath: string; projectDir: string;
                     port: uint16 = 0; verbose = false): WallProxy =
  ## Bind 127.0.0.1:port (0 = ephemeral), load the policy, spawn the
  ## accept loop on a background thread. Port 0 lets the caller read
  ## back `proxy.port`; consumers that need a fixed port range (the
  ## Windows fence story) pass explicit ports instead.
  when defined(windows):
    # The fence permits loopback egress only to remote ports
    # FirstProxyPort..LastProxyPort (wfp.nim, the single source: the
    # WFP permit filters and this bind loop must agree or the fenced
    # child cannot reach the proxy). An ephemeral port is unreachable
    # through the fence: try each port in the range until one binds.
    for p in FirstProxyPort .. LastProxyPort:
      try:
        return startProxyListeners(policyPath, projectDir, p, "", verbose)
      except CatchableError:
        continue
    raise newException(OSError,
      "sandwall proxy: no free port in the fence range " &
      $FirstProxyPort & "-" & $LastProxyPort)
  else:
    startProxyListeners(policyPath, projectDir, port, "", verbose)

proc startWallProxy*(policyPath: string; projectDir: string;
                     unixSockPath: string; port: uint16 = 0;
                     verbose = false): WallProxy =
  ## As startWallProxy, plus a second listener on the AF_UNIX socket at
  ## `unixSockPath`. A filesystem unix socket crosses netns boundaries,
  ## so this is how the unfenced parent offers the proxy to a fenced
  ## child (see wall/netns.nim). Same accept loop, family AF_UNIX; peer
  ## address checks are skipped (filesystem perms are the ACL).
  startProxyListeners(policyPath, projectDir, port, unixSockPath, verbose)

when defined(posix):
  proc proxyChild(dir, policyPath, projectDir: string; sockFd: SocketHandle;
                  deathFd, portFd: cint; verbose: bool) =
    ## The forked proxy's whole lifetime: serve until the death pipe
    ## says the sandboxed command tree is gone, then clean up the run
    ## dir and exit. The dir exists only while this process lives, so a
    ## crashed parent never leaves a listening proxy behind; the dir is
    ## recreated below when the parent vanished before the child started
    ## (the kernel keeps the bound sockets either way, this is for the
    ## unix listener path and cleanup symmetry).
    createDir(dir)
    let ctx = ProxyCtx(sh: ProxyShared(policyPath: policyPath,
                                       projectDir: projectDir,
                                       verbose: verbose,
                                       running: true))
    ctx.sh.listeners.add(sockFd)
    when defined(linux):
      ctx.sh.listeners.add(listenUnix(dir / "proxy.sock"))
    initLock(ctx.sh.lock)
    ctx.sh.loadList()
    var sa: Sockaddr_in
    var slen = SockLen(sizeof(sa))
    if getsockname(sockFd, cast[ptr SockAddr](addr sa), addr slen) != 0:
      raiseOSError(osLastError())
    let port = uint16(nativesockets.ntohs(sa.sin_port))
    # Port back to the parent over a pipe: plain write(), not sendFd
    # (posix.send is for sockets and fails ENOTSOCK on pipes).
    var ps = $port
    discard posix.write(portFd, addr ps[0], ps.len)
    discard posix.close(portFd)
    while true:
      var fds = @[TPollfd(fd: deathFd, events: POLLIN, revents: 0)]
      for l in ctx.sh.listeners:
        fds.add TPollfd(fd: l.cint, events: POLLIN, revents: 0)
      let r = poll(addr fds[0], fds.len.Tnfds, -1)
      if r < 0:
        if osLastError().cint == EINTR: continue
        break
      if fds[0].revents != 0: break   # command tree is gone
      for i in 1 ..< fds.len:
        if (fds[i].revents and POLLIN) == 0: continue
        let fd = posix.accept(SocketHandle(fds[i].fd), nil, nil)
        if fd == osInvalidSocket:
          if osLastError().cint == EINTR: continue
          sleep(10)
          continue
        ctx.sh.maybeReload()
        (addr ctx.sh).serveAsync(fd)
        break
    for l in ctx.sh.listeners:
      discard posix.close(l)
    deinitLock(ctx.sh.lock)
    removeDir(dir)


type
  SpawnedProxy* = object
    ## A per-invocation wall proxy, forked before any restriction is
    ## applied so it keeps full network access. Lives exactly as long
    ## as the sandboxed command tree (death pipe); there is one proxy
    ## per run and never a shared instance.
    port*: uint16          ## loopback TCP port the proxy bound
    runDir*: string        ## holds proxy.sock (linux) and any policy copy
    sockPath*: string      ## AF_UNIX listener, linux only ("" elsewhere)
    pid*: int32   ## Posix Pid; unused on Windows

when defined(posix):
  proc spawnWallProxy*(policyPath, projectDir: string;
                       runDir = ""; verbose = false): SpawnedProxy =
    ## Fork the wall proxy as a child process and return where it
    ## listens. Call BEFORE restrict()/exec: after exec the in-process
    ## proxy threads would be gone, and after restrict the child would
    ## inherit the fence and be useless. `policyPath` is watched for
    ## mtime changes, so editing the rules file between (or during) runs
    ## is picked up on the next connection.
    ##
    ## The run dir (/tmp/sandwall-PID) is removed by the child on exit.
    ## The child exits as soon as the last holder of the death pipe is
    ## gone, which is when the restricting process and every descendant
    ## of the command it exec'd have died.
    let runDir = if runDir.len > 0: runDir
                 else: getTempDir() / ("sandwall-" & $getCurrentProcessId())
    createDir(runDir)
    let sock = newSocket(buffered = false)
    sock.setSockOpt(OptReuseAddr, true)
    sock.bindAddr(Port(0), "127.0.0.1")
    sock.listen()
    var deathPipe, portPipe: array[2, cint]
    if posix.pipe(deathPipe) != 0 or posix.pipe(portPipe) != 0:
      raiseOSError(osLastError())
    let pid = posix.fork()
    if pid == 0:
      discard posix.close(deathPipe[1])
      discard posix.close(portPipe[0])
      try:
        proxyChild(runDir, policyPath, projectDir, sock.getFd(),
                   deathPipe[0], portPipe[1], verbose)
      except CatchableError:
        discard
      exitnow(0)
    if pid < 0:
      raiseOSError(osLastError())
    discard posix.close(deathPipe[0])
    discard posix.close(portPipe[1])
    var buf = newString(8)
    let n = posix.read(portPipe[0], addr buf[0], 8)
    discard posix.close(portPipe[0])
    if n <= 0:
      raise newException(IOError, "sandwall: wall proxy failed to start")
    buf.setLen(n)
    result.port = uint16(parseInt(buf))
    result.runDir = runDir
    when defined(linux):
      result.sockPath = runDir / "proxy.sock"
    result.pid = pid
    # The death pipe write end is intentionally left open and leaked:
    # the exec'd command and its descendants hold it, and its close is
    # what tells the proxy child to exit. Same trick as the netns
    # bridge (wall/netns.nim).


proc stopWallProxy*(p: var WallProxy) =
  ## Close the listener, join the accept thread. Client threads are
  ## detached; closing their sockets on process exit is the OS's job.
  if p.sock == nil: return
  let ctx = p.acceptCtx
  if ctx != nil:
    ctx.sh.running = false
    joinThread(ctx.acceptThread)
  when defined(posix):
    p.sock.close()
  else:
    closeSock(p.sock.getFd())
  p.sock = nil
  if ctx != nil:
    deinitLock(ctx.sh.lock)
  p.acceptCtx = nil


proc setProxyEnv*(port: uint16) =
  ## Point the process's proxy env at the wall proxy on 127.0.0.1:port.
  ## http(s)_proxy for CONNECT, ALL_PROXY=socks5h so DNS happens at the
  ## proxy (a fenced child has no resolver). NO_PROXY is cleared on
  ## purpose: loopback targets must go through the proxy too, since the
  ## fence permits only loopback and the allowlist lives in the proxy.
  ## WALL_PROXY_PORT is for tools that speak to the proxy directly
  ## (the connect adapter reads it).
  let hp = "http://127.0.0.1:" & $port
  let sp = "socks5h://127.0.0.1:" & $port
  putEnv("http_proxy", hp)
  putEnv("https_proxy", hp)
  putEnv("HTTP_PROXY", hp)
  putEnv("HTTPS_PROXY", hp)
  putEnv("ALL_PROXY", sp)
  putEnv("all_proxy", sp)
  putEnv("NO_PROXY", "")
  putEnv("no_proxy", "")
  putEnv("WALL_PROXY_PORT", $port)

## Tests for sandwall.
##
## Two layers:
##   1. CLI tests: invoke the `sandwall RULES -- CMD` binary, check the
##      command is confined.
##   2. Library tests: each scenario forks a child (since a Landlock domain
##      is permanent for the thread that applies it), so isolation is built in.
##
## Run via `nimble test`.

import std/[os, osproc, unittest, strutils]
when defined(windows):
  import std/streams

# --------------------------------------------------------------------------
# helpers

proc sandwallExe(): string =
  ## The freshly built sandwall binary at the project root. The `nimble test`
  ## task builds it there before running the tests. Derived from this test
  ## executable's own location (getAppFilename) rather than
  ## currentSourcePath, which is a COMPILE-TIME path - wrong for a
  ## cross-compiled binary run on another host (the Windows tests are
  ## cross-built on Linux and run on a Windows machine).
  let testDir = parentDir(getAppFilename())
  result = parentDir(testDir) / "sandwall"
  when defined(windows): result.add(".exe")

proc tempDir(name: string): string =
  result = getTempDir() / ("sandwall-test-" & name)
  removeDir(result)
  createDir(result)

proc expectFile(path: string): bool = fileExists(path)

# On Windows the dedicated-user backend needs the one-time elevated
# `sandwall setup` (sandbox user + credentials). CI runners have no
# sandbox user; every spawn-through-backend test would fail with
# "user does not exist". Gate the bodies on backend presence (skip()
# alone does not stop the body from running). The backend itself is
# validated on a real machine (see CHANGELOG 0.4.0).
when defined(windows):
  import sandwall
  # Runtime probe, not const: backendSupported calls CryptUnprotectData
  # (FFI), which cannot run at compile time.
  let winBackendReady = sandwall.backendSupported()
else:
  const winBackendReady = true

template backendGuard*(body: untyped): untyped =
  when defined(windows):
    if winBackendReady:
      body
    else:
      skip()
  else:
    body

proc systemReadDirs(): seq[string] =
  ## Read-only system dirs used by library tests that call restrict()
  ## directly. The CLI path and the backends auto-add OS-specific baselines,
  ## but library callers pass their own lists. Kept minimal here since the
  ## backends also auto-add /usr, /bin, /dev/*, etc.
  when defined(windows): @[]
  elif defined(macosx): @[]
  else: @[]

proc redirectCmd(path: string): string =
  ## A shell command that writes "ok" to `path`, using the OS's native shell.
  ## posix uses `sh -c`; Windows uses `cmd /c` (no `sh` on a stock runner).
  when defined(windows):
    "cmd /c \"echo ok > " & path & "\""
  else:
    "sh -c 'echo ok > " & path & "'"

proc catCmd(path: string): string =
  ## A command that reads `path` to stdout: `type` on Windows, `cat` on posix.
  when defined(windows):
    "cmd /c type " & path.quoteShell
  else:
    "cat " & path.quoteShell

proc rulesFile(name, text: string): string =
  ## Write a policy file for the CLI tests and return its path.
  result = tempDir("rules-" & name) / "rules.txt"
  writeFile(result, text)

proc sw(rules: string; cmd: string): string =
  ## A full sandwall CLI invocation line.
  sandwallExe().quoteShell & " " & rules.quoteShell & " -- " & cmd

proc swIn(dir, rules, cmd: string): int =
  ## A sandboxed run with `dir` as the working directory. The child's
  ## cwd is this process's cwd, so it has to be somewhere the policy
  ## lets the sandbox user reach - exactly as 3code runs it, from a
  ## granted project root.
  execCmdEx(sw(rules, cmd), workingDir = dir)[1]

proc aclEvents(outp: string): seq[(string, string)] =
  ## The DACL reads and writes one run performed, as the ACL layer
  ## reports them under SWDBG (`SWDBG aclread|aclwrite <path>`).
  for line in outp.splitLines:
    for op in ["aclread", "aclwrite"]:
      let pre = "SWDBG " & op & " "
      if line.startsWith(pre):
        result.add (op, line[pre.len .. ^1])

proc aclWrites(outp: string): seq[string] =
  ## Paths whose DACL one run rewrote. A write is what costs: NTFS
  ## reconciles the subtree of an inheritable change even when the ACE
  ## bytes are identical, which is tens of seconds on a real profile.
  for (op, path) in aclEvents(outp):
    if op == "aclwrite": result.add path

proc swInDbg(dir, rules, cmd: string): (string, int) =
  ## A sandboxed run that reports what it did to the DACLs it touched.
  putEnv("SWDBG", "1")
  defer: delEnv("SWDBG")
  execCmdEx(sw(rules, cmd), workingDir = dir)

# --------------------------------------------------------------------------
# CLI tests (shell out to the binary)

suite "sandwall CLI (sandboxed exec)":
  test "allow allowed, write denied":
    backendGuard:
      let a = tempDir("cli-a")
      let d = tempDir("cli-d")
      let rules = rulesFile("a", "allow " & a & "/\n")
      # the allowed write runs in one invocation, the denied in another,
      # because a failing redirect makes the shell exit nonzero.
      discard execCmd(sw(rules, redirectCmd(a / "x.txt")))
      let rcDenied = execCmd(sw(rules, redirectCmd(d / "y.txt")))
      check: expectFile(a / "x.txt")
      check: rcDenied != 0
      check: not expectFile(d / "y.txt")

  test "one-level allow reaches the files in a dir, not its subdirs":
    # `allow <dir>` (no trailing separator) is the one-level form: the
    # directory itself plus the files directly in it. A subdirectory in
    # it is not covered, which is what keeps an approved ask from
    # granting a whole tree.
    backendGuard:
      let a = tempDir("onelevel")
      writeFile(a / "in.txt", "in")
      createDir(a / "sub")
      writeFile(a / "sub" / "deep.txt", "deep")
      let rules = rulesFile("onelevel", "ask /\nallow " & a & "\n")
      check: execCmd(sw(rules, catCmd(a / "in.txt"))) == 0
      check: execCmd(sw(rules, catCmd(a / "sub" / "deep.txt"))) != 0
      # the directory itself is listable: the rule names it
      when defined(windows):
        check: execCmd(sw(rules, "cmd /c dir /b " & a.quoteShell)) == 0
      else:
        check: execCmd(sw(rules, "ls " & a.quoteShell)) == 0

  # posix-only: targets /usr/bin, which has no Windows analogue.
  when not defined(windows):
    test "cannot modify system dir":
      let a = tempDir("sys-a")
      let rules = rulesFile("sys", "allow " & a & "/\n")
      let target = "/usr/bin/sandwall_should_not_exist_" & $getCurrentProcessId()
      let rc = execCmd(sw(rules, "touch " & target))
      check: rc != 0
      check: not fileExists(target)

    test "home stays confined; /etc is baseline-readable":
      # Real system dirs, sandboxrc-style. $HOME is not in the policy,
      # so the read must fail; a profile that under-enforces (e.g. a
      # Seatbelt deny that doesn't stick, or a Landlock rule that
      # silently widens) passes every tempdir test but fails here.
      # /etc is a baseline-read path by design (resolver config, certs),
      # so the read succeeds; an explicit deny must override the
      # baseline.
      let a = tempDir("sysread-a")
      let marker = getHomeDir() / ".sandwall_test_marker_" & $getCurrentProcessId()
      writeFile(marker, "secret")
      try:
        let rules = rulesFile("sysread", "allow " & a & "/\n")
        let rcHome = execCmd(sw(rules, catCmd(marker)))
        check: rcHome != 0
        when defined(linux):
          # Baseline readability + the deny-carve-out are Landlock
          # specifics (Seatbelt punches denies with trailing rules;
          # Windows ACLs subtract natively).
          let rcEtc = execCmd(sw(rules, catCmd("/etc/hosts")))
          check: rcEtc == 0
          let denyEtc = rulesFile("sysread-denyetc",
            "allow " & a & "/\ndeny /etc/\n")
          check: execCmd(sw(denyEtc, catCmd("/etc/hosts"))) != 0
          let denyHosts = rulesFile("sysread-denyhosts",
            "allow " & a & "/\ndeny /etc/hosts\n")
          check: execCmd(sw(denyHosts, catCmd("/etc/hosts"))) != 0
          check: execCmd(sw(denyHosts, catCmd("/etc/hostname"))) == 0
          let denySsh = rulesFile("sysread-denyssh",
            "allow " & a & "/\ndeny /etc/ssh/\n")
          check: execCmd(sw(denySsh, catCmd("/etc/ssh/ssh_config"))) != 0
          check: execCmd(sw(denySsh, catCmd("/etc/hostname"))) == 0
      finally:
        removeFile(marker)

  test "readonly path is readable but not writable":
    backendGuard:
      let rw = tempDir("ro-rw")
      let ro = tempDir("ro-ro")
      writeFile(ro / "secret.txt", "topsecret")
      let rules = rulesFile("ro", "allow " & rw & "/\nreadonly " & ro & "/\n")
      # read from the read-only path succeeds
      let rcRead = execCmd(sw(rules, catCmd(ro / "secret.txt")))
      check: rcRead == 0
      # write to the read-only path fails
      let rcWrite = execCmd(sw(rules, redirectCmd(ro / "new.txt")))
      check: rcWrite != 0
      check: not fileExists(ro / "new.txt")

  test "missing rules file errors":
    backendGuard:
      let rc = execCmd(sandwallExe().quoteShell & " /nonexistent-rules -- true")
      check: rc == 2

  test "no command given errors":
    backendGuard:
      let rules = rulesFile("nocmd", "allow /tmp/\n")
      let rc = execCmd(sandwallExe().quoteShell & " " & rules.quoteShell)
      check: rc == 2

  test "deny narrows a writable root (sub-path deny)":
    backendGuard:
      # The grammar's last-wins narrowing, compiled to the backend: a
      # denied subpath under a writable root is unreachable while the
      # rest of the root stays writable. On Linux this exercises the
      # userns+bind-mask path; on Seatbelt the ordered profile.
      let rw = tempDir("deny-rw")
      let sub = rw / "locked"
      createDir(sub)
      writeFile(sub / "secret.txt", "x")
      let rules = rulesFile("deny", "allow " & rw & "/\ndeny " & sub & "/\n")
      # The probe reads the denied secret and reports DENIED on failure.
      # sh/cmd both exit nonzero on a failed read; wrap so the CLI rc is 0
      # and we assert on the marker instead.
      when defined(windows):
        let probe = "cmd /c \"type " & (sub / "secret.txt") &
          " 2>NUL || echo DENIED\""
      else:
        let probe = "sh -c " & ("cat " & (sub / "secret.txt").quoteShell &
          " 2>/dev/null || echo DENIED").quoteShell
      let (outp, rc) = execCmdEx(sw(rules, probe))
      check: rc == 0
      check: "DENIED" in outp
      # Sibling writes still work.
      let wrc = execCmd(sw(rules, redirectCmd(rw / "fine.txt")))
      check: wrc == 0
      check: fileExists(rw / "fine.txt")
      # The host's view is untouched (POSIX: the mask lives in the child's
      # mount namespace; Windows: the deny ACE is rolled back after the run).
      check: readFile(sub / "secret.txt") == "x"

  when defined(windows):
    test "a parent granted by an earlier run is narrowed back to traverse":
      # ALLOW stamps outlive the run (that is what keeps the next command
      # fast), so a run whose own root was a profile directory - 3code
      # started in the user's home, where the default policy's `allow .\`
      # grants it - leaves that whole directory granted full-access and
      # inherited, permanently. A later run rooted inside it must shrink
      # that grant back to traverse, or the fence is a no-op over the
      # whole profile: every command could read and write every file
      # under it, policy or no policy.
      backendGuard:
        let parent = tempDir("stale-parent")
        let proj = parent / "proj"
        createDir(proj)
        # The earlier, wider run: its root is the parent itself.
        let wide = rulesFile("stale-wide", "allow " & parent & "/\n")
        discard swIn(parent, wide, redirectCmd(parent / "seed.txt"))
        check: expectFile(parent / "seed.txt")
        # ... and its inheritable ACE covers the subdirectory.
        discard swIn(parent, wide, redirectCmd(proj / "inherited.txt"))
        check: expectFile(proj / "inherited.txt")
        # The narrower run: rooted at the subdirectory only.
        let narrow = rulesFile("stale-narrow", "allow " & proj & "/\n")
        let escape = parent / "escape.txt"
        let rc = swIn(proj, narrow, redirectCmd(escape))
        check: rc != 0
        check: not expectFile(escape)
        # The narrow root itself still works, so the narrowing did not
        # break the run it was protecting.
        discard swIn(proj, narrow, redirectCmd(proj / "inside.txt"))
        check: expectFile(proj / "inside.txt")

    test "a cwd that is a root ancestor costs one DACL pass, not a rewrite":
      # The cwd is handed to the child, and CreateProcessWithLogonW wants
      # to read it, while a root ancestor only needs traverse. Stamping
      # traverse-first and read+execute-after rewrote the same directory
      # twice on every command (and once more per root sharing the chain):
      # the ACE oscillated (X) -> (RX) -> (X), and each write makes NTFS
      # reconcile the subtree - the 70-95 s per command measured on a
      # real profile. Rights are now chosen by the directory's role on
      # the first pass, so an unchanged policy is silent.
      backendGuard:
        let base = tempDir("cwd-anc")
        let proj = base / "proj"
        createDir(proj)
        let rules = rulesFile("cwd-anc", "allow " & proj & "/\n")
        # First run stamps the chain (base among the ancestors).
        check: swIn(base, rules, "cmd /c exit") == 0
        let (outp, rc) = swInDbg(base, rules, "cmd /c exit")
        check: rc == 0
        check: aclWrites(outp).len == 0
        # ... and the child still runs, from that exact cwd.
        check: swIn(base, rules, "cmd /c cd") == 0

    test "a cwd that is a policy root keeps its own grant":
      backendGuard:
        let a = tempDir("cwd-root")
        let rules = rulesFile("cwd-root", "allow " & a & "/\n")
        check: swIn(a, rules, "cmd /c exit") == 0
        let (outp, rc) = swInDbg(a, rules, "cmd /c exit")
        check: rc == 0
        # The root's inherited full grant is already in place; being the
        # cwd must not add a narrower read+execute stamp on top of it.
        check: aclWrites(outp).len == 0
        check: swIn(a, rules, redirectCmd(a / "w.txt")) == 0
        check: expectFile(a / "w.txt")

    test "a cwd granted by an earlier run is narrowed once it is only an ancestor":
      # The other direction: the cwd used to BE the root, so it carries a
      # full inherited grant; a policy rooted below it must shrink that to
      # read+execute (the child can list it, not write it) and then leave
      # it alone on the next run.
      backendGuard:
        let base = tempDir("cwd-narrow")
        let proj = base / "proj"
        createDir(proj)
        let wide = rulesFile("cwd-narrow-wide", "allow " & base & "/\n")
        check: swIn(base, wide, redirectCmd(base / "seed.txt")) == 0
        check: expectFile(base / "seed.txt")
        let narrow = rulesFile("cwd-narrow-narrow", "allow " & proj & "/\n")
        check: swIn(base, narrow, redirectCmd(proj / "in.txt")) == 0
        check: expectFile(proj / "in.txt")
        check: swIn(base, narrow, redirectCmd(base / "escape.txt")) != 0
        check: not expectFile(base / "escape.txt")
        let (outp, rc) = swInDbg(base, narrow, "cmd /c exit")
        check: rc == 0
        check: aclWrites(outp).len == 0

    test "a one-level root keeps its grant instead of being narrowed per run":
      # `allow X` (no trailing separator) stamps X and the files directly
      # in it without inheritance. Those files' ancestors include X, so an
      # ancestor pass narrowed X back to traverse after X had been granted
      # full: three DACL writes on X per command, each reconciling its
      # subtree. 3code's default policy names Temp exactly this way, so
      # every command paid it.
      backendGuard:
        let base = tempDir("onelevel")
        let one = base / "one"
        let sub = base / "proj"
        createDir(one)
        createDir(sub)
        writeFile(one / "x.txt", "hi")
        let rules = rulesFile("onelevel",
          "allow " & sub & "/\nallow " & one & "\n")
        check: swIn(sub, rules, "cmd /c exit") == 0
        let (outp, rc) = swInDbg(sub, rules, "cmd /c exit")
        check: rc == 0
        check: aclWrites(outp).len == 0
        # Still the same one-level policy: the file is reachable, a new
        # file beside it can be written, and a subdirectory cannot.
        check: swIn(sub, rules, redirectCmd(one / "y.txt")) == 0
        check: expectFile(one / "y.txt")
        createDir(one / "deep")
        check: swIn(sub, rules, redirectCmd(one / "deep" / "z.txt")) != 0
        check: not expectFile(one / "deep" / "z.txt")

    test "a shared ancestor chain is walked once per run":
      # The default policy names a project root and a Temp root: both
      # chains meet at C:\Users\<user>, and the cwd sits on that chain.
      # Each directory gets one DACL pass, not one per root plus the cwd.
      backendGuard:
        let base = tempDir("anc-once")
        let one = base / "one"
        let two = base / "two"
        createDir(one)
        createDir(two)
        let rules = rulesFile("anc-once",
          "allow " & one & "/\nallow " & two & "/\n")
        discard swIn(base, rules, "cmd /c exit")
        let (outp, rc) = swInDbg(base, rules, "cmd /c exit")
        check: rc == 0
        var basePasses = 0
        for (_, path) in aclEvents(outp):
          if cmpIgnoreCase(path, base) == 0: inc basePasses
        check: basePasses == 1

    test "host rules are accepted and fence egress (airgap)":
      # Loopback-hermetic: a rules file with a host rule must run the
      # child (the CLI must NOT reject host rules), hand it the proxy
      # env, and leave it with no network at all (the fence blocks
      # non-loopback egress at the kernel - the airgap posture).
      backendGuard:
        let a = tempDir("net-a")
        let rules = rulesFile("netw", "allow " & a & "/\nallow example.com\n")
        let probe = "cmd /c \"echo p=%http_proxy% & curl -s --noproxy * " &
          "--max-time 3 http://example.com/ 2>NUL || echo OFFLINE\""
        let (outp, rc) = execCmdEx(sw(rules, probe))
        check: rc == 0
        check: "p=http://127.0.0.1:" in outp   # proxy env inherited
        check: "OFFLINE" in outp               # direct egress fenced

    test "readonly path under a writable root blocks writes and rolls back":
      # NTFS unions ALLOW ACEs, so an explicit RX alone cannot subtract
      # inherited FullControl from a parent writable root. The backend
      # stamps a temporary FILE_DENY_WRITE ACE and strips it in endRun().
      backendGuard:
        let rw = tempDir("ro-under-rw")
        let guard = rw / "guard.txt"
        writeFile(guard, "keep")
        let rules = rulesFile("ro-under-rw",
          "allow " & rw & "/\nreadonly " & guard & "\n")
        check: swIn(rw, rules, catCmd(guard)) == 0
        let wrc = swIn(rw, rules, redirectCmd(guard))
        check: wrc != 0
        check: readFile(guard) == "keep"
        # DENY rolled back: host still owns and can overwrite the file.
        writeFile(guard, "host-ok")
        check: readFile(guard) == "host-ok"

    test "write-restricted token blocks C:\\Users\\Public and C:\\ProgramData":
      backendGuard:
        let a = tempDir("wrestrict")
        let rules = rulesFile("wrestrict", "allow " & a & "/\n")
        let tag = $getCurrentProcessId()
        let pub = r"C:\Users\Public\sandwall_test_" & tag & ".txt"
        let pd = r"C:\ProgramData\sandwall_test_" & tag & ".txt"
        try:
          check: swIn(a, rules, redirectCmd(pub)) != 0
          check: not fileExists(pub)
          check: swIn(a, rules, redirectCmd(pd)) != 0
          check: not fileExists(pd)
        finally:
          try: removeFile(pub) except CatchableError: discard
          try: removeFile(pd) except CatchableError: discard

    test "concurrent sessions stay read and write isolated across slots":
      backendGuard:
        let a = tempDir("conc-a")
        let b = tempDir("conc-b")
        writeFile(a / "secret.txt", "SECRET_A")
        writeFile(b / "secret.txt", "SECRET_B")
        let batA = a / "run.cmd"
        let batB = b / "run.cmd"
        writeFile(batA, "@echo off\r\nping -n 2 127.0.0.1 >NUL\r\n" &
          "echo OK > \"" & (a / "own.txt") & "\"\r\n" &
          "echo LEAK > \"" & (b / "from_a.txt") & "\" 2>NUL\r\n" &
          "type \"" & (b / "secret.txt") & "\" 2>NUL\r\n")
        writeFile(batB, "@echo off\r\nping -n 2 127.0.0.1 >NUL\r\n" &
          "echo OK > \"" & (b / "own.txt") & "\"\r\n" &
          "echo LEAK > \"" & (a / "from_b.txt") & "\" 2>NUL\r\n" &
          "type \"" & (a / "secret.txt") & "\" 2>NUL\r\n")
        let rulesA = rulesFile("conc-a", "allow " & a & "/\n")
        let rulesB = rulesFile("conc-b", "allow " & b & "/\n")
        let pA = startProcess(sandwallExe(), workingDir = a,
          args = [rulesA, "--", "cmd", "/c", batA],
          options = {poStdErrToStdOut})
        let pB = startProcess(sandwallExe(), workingDir = b,
          args = [rulesB, "--", "cmd", "/c", batB],
          options = {poStdErrToStdOut})
        let outA = pA.outputStream.readAll()
        let outB = pB.outputStream.readAll()
        discard pA.waitForExit()
        discard pB.waitForExit()
        pA.close()
        pB.close()
        check: fileExists(a / "own.txt")
        check: fileExists(b / "own.txt")
        check: not fileExists(b / "from_a.txt")
        check: not fileExists(a / "from_b.txt")
        check: "SECRET_B" notin outA
        check: "SECRET_A" notin outB

    test "setupState reports ssReady and cleanupLegacySandwallAces strips nested extraPaths":
      backendGuard:
        check: setupState() == ssReady
        let base = tempDir("legacy-clean")
        let nested = base / "deep" / "proj"
        let other = tempDir("legacy-other")
        createDir(nested)
        writeFile(nested / "secret.txt", "LEGACY_SECRET")
        # Simulate a pre-0.5.26 explicit `sandwall` user ACE on a nested project.
        check: grantExecute(nested)
        let rules = rulesFile("legacy-other", "allow " & other & "/\n")
        # Before cleanup, the legacy `sandwall` user ACE leaks into another slot.
        check: swIn(other, rules, catCmd(nested / "secret.txt")) == 0
        # After cleanup with extraPaths, the stale `sandwall` ACE is gone.
        cleanupLegacySandwallAces([nested])
        check: swIn(other, rules, catCmd(nested / "secret.txt")) != 0

    test "drive root, Users, Public, and ProgramData cannot be listed":
      backendGuard:
        let a = tempDir("nolist-a")
        let rules = rulesFile("nolist-a", "allow " & a & "/\n")
        check: swIn(a, rules, "cmd /c dir /b " & quoteShell(a)) == 0
        check: swIn(a, rules, r"cmd /c dir /b C:\") != 0
        check: swIn(a, rules, r"cmd /c dir /b C:\Users") != 0
        check: swIn(a, rules, r"cmd /c dir /b C:\Users\Public") != 0
        check: swIn(a, rules, r"cmd /c dir /b C:\ProgramData") != 0
        # Explicitly granting C:\ (readonly or allow) lifts the root list-deny
        # for that run and restores it afterward.
        let rulesRoC = rulesFile("list-roc", "allow " & a & "/\nreadonly C:\\\n")
        check: swIn(a, rulesRoC, r"cmd /c dir /b C:\") == 0
        let rulesRwC = rulesFile("list-rwc", "allow " & a & "/\nallow C:\\\n")
        check: swIn(a, rulesRwC, r"cmd /c dir /b C:\") == 0
        # After endRun() restores the list-deny, default policy denies C:\ again.
        check: swIn(a, rules, r"cmd /c dir /b C:\") != 0

    test "readonly OS system roots skip ACL stamping and stay readable":
      backendGuard:
        let a = tempDir("sys-ro")
        let rules = rulesFile("sys-ro",
          "allow " & a & "/\n" &
          "readonly C:\\Windows\n" &
          "readonly C:\\Program Files\n" &
          "readonly C:\\Program Files (x86)\n")
        let (outp, rc) = swInDbg(a, rules, r"cmd /c dir /b C:\Windows\System32\cmd.exe")
        check: rc == 0
        check: "cmd.exe" in outp.toLowerAscii
        for w in aclWrites(outp):
          let wl = w.toLowerAscii
          check: not wl.startsWith(r"c:\windows")
          check: not wl.startsWith(r"c:\program files")

  when defined(linux):
    test "host rules fence the network (allowed via proxy, direct blocked)":
      # A loopback HTTP one-shot plus a rules file allowing it: curl
      # through the auto-spawned proxy succeeds, bypassing the proxy
      # hits the netns fence. Loopback-only, hermetic.
      let a = tempDir("net-a")
      let rules = rulesFile("net", "allow " & a & "/\nallow 127.0.0.1\n")
      let probe = "echo p=$http_proxy; " &
        "curl -spx $http_proxy --max-time 4 http://127.0.0.1:9/ " &
        "2>/dev/null || echo PROXY-REACHED; " &
        "curl -s --noproxy '*' --max-time 2 http://127.0.0.1:9/ " &
        "2>/dev/null || echo DIRECT-BLOCKED"
      let (outp, rc) = execCmdEx(sw(rules, "sh -c " & probe.quoteShell))
      check: rc == 0
      # Connection refused (port 9 closed) proves the proxy answered;
      # a fence-blocked attempt would time out instead.
      check: "PROXY-REACHED" in outp
      check: "DIRECT-BLOCKED" in outp

# --------------------------------------------------------------------------
# library tests (fork a child per scenario)

# Profile generation is pure string assembly, so it runs on every
# POSIX host (the seatbelt module itself links on Linux too); the
# runtime restrict tests below stay macOS-only.
when defined(posix):
  import sandwall/seatbelt

  suite "seatbelt profile generation":
    test "public /tmp, /var/tmp, /etc spellings privatize":
      # /tmp, /var/tmp, /etc are symlinks into /private on macOS and
      # seatbelt subpath filters match the resolved vnode path, not
      # the caller's spelling: a writable rule written `allow /tmp`
      # never fires and every write EPERMs (xcrun cache, TMPDIR
      # compiler temps). The emitted profile must carry the /private
      # spelling; already-private spellings pass through and dedup
      # against their public twins.
      let p = seatbelt.buildProfile(
        ["/tmp", "/var/tmp", "/private/tmp", "/Users/x/proj"],
        ["/etc/ssh"])
      check "(subpath \"/private/tmp\")" in p
      check "(subpath \"/private/var/tmp\")" in p
      check "(subpath \"/private/etc/ssh\")" in p
      check "(subpath \"/Users/x/proj\")" in p
      check "(subpath \"/tmp\")" notin p
      check "(subpath \"/var/tmp\")" notin p
      check "(subpath \"/etc/ssh\")" notin p
      # the public/private twins deduped to one writable rule
      check p.count("(allow process-exec file-write* file-read*\n" &
        "  (subpath \"/private/tmp\"))") == 1
      # /Applications rides the macOS baseline: without it no
      # app-bundled binary (xcodebuild's Xcode.app target, any bundled
      # CLI) execs. The Linux baseline carries its own /opt instead.
      when defined(macosx):
        check "(subpath \"/Applications\")" in p

    test "profile carries the JVM and process-control allows":
      # java/javac die under (deny default) through operations no path
      # rule can reach (issue: 3code #66, warp report). The JVM's
      # startup read of kern.grade_cputype is classified by the kernel
      # as a sysctl-write (the sysctl is registered CTL_RW, so even
      # reads gate as writes), and its getpwuid user lookup goes
      # through opendirectoryd's mach service. Test harnesses also
      # signal and query the children they spawn; those allows must
      # stay scoped to same-sandbox targets, never bare.
      let p = seatbelt.buildProfile(["/tmp"], [])
      check "(allow sysctl-write (sysctl-name \"kern.grade_cputype\"))" in p
      check "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))" in p
      check "(allow signal (target same-sandbox))" in p
      check "(allow process-info* (target same-sandbox))" in p
      # scoping: no unfiltered write/lookup slipped in
      check "(allow sysctl-write)\n" notin p
      check "(allow mach-lookup)\n" notin p
      check "(allow signal)\n" notin p
      check "(allow process-info*)\n" notin p

    test "writable paths carry unix-socket bind/connect":
      # dotnet's diagnostic sockets and MSBuild's worker nodes bind
      # AF_UNIX sockets under the temp dir; tsx and VS Code IPC under
      # the project dir. Seatbelt gates socket creation (system-socket),
      # bind, and connect as network ops no file rule reaches, so a
      # writable path alone was file-full but socket-dead and .NET
      # builds died under an `allow /tmp` (3code #55, claude-code
      # #41254; codex #12702 and Anthropic's sandbox-runtime ship the
      # same three-op shape). Bind stays write-scoped, connect also
      # follows read paths - `readonly /var/run/docker.sock` is the
      # shape for talking to a service socket, matching Landlock
      # where connect() is not gated at all. The socket path is spelled
      # private and fictional so normalize cannot rewrite it through a
      # host symlink layout (/var/run is /run on Linux).
      let p = seatbelt.buildProfile(
        ["/tmp", "/Users/x/proj"], ["/private/var/run/service.sock"])
      check "(allow system-socket (socket-domain AF_UNIX))" in p
      check "(allow network-bind (local unix-socket\n" &
        "  (subpath \"/private/tmp\")))" in p
      check "(allow network-outbound (remote unix-socket\n" &
        "  (subpath \"/private/tmp\")))" in p
      check "(allow network-bind (local unix-socket\n" &
        "  (subpath \"/Users/x/proj\")))" in p
      check "(allow network-outbound (remote unix-socket\n" &
        "  (subpath \"/private/var/run/service.sock\")))" in p
      # readonly narrows to connect-only: never bind
      check "(deny network-bind (local unix-socket\n" &
        "  (subpath \"/private/var/run/service.sock\")))" in p
      # scoping: no unfiltered socket allows slipped in
      check "(allow network-bind (local unix-socket))" notin p
      check "(allow network-outbound (remote unix-socket))" notin p

    test "denied paths lose their unix sockets too":
      # Bind and connect are network ops, so the file denies alone
      # leave a denied path socket-reachable under a writable root
      # (3code's policy-file guard and `deny ~/.ssh` under `allow *`
      # rely on the hole being punched).
      let p = seatbelt.buildProfile(["/Users/x"], [], ["/Users/x/.ssh"])
      check "(deny network-bind (local unix-socket\n" &
        "  (subpath \"/Users/x/.ssh\")))" in p
      check "(deny network-outbound (remote unix-socket\n" &
        "  (subpath \"/Users/x/.ssh\")))" in p

    test "includeBaseline = false omits implicit OS baseline paths":
      let p = seatbelt.buildProfile(["/Users/x/proj"], ["/opt/custom"],
                                    includeBaseline = false)
      check "(subpath \"/Users/x/proj\")" in p
      check "(subpath \"/opt/custom\")" in p
      check "(subpath \"/usr\")" notin p
      check "(subpath \"/bin\")" notin p
      check "(subpath \"/etc\")" notin p
      check "(subpath \"/dev/null\")" notin p
      when defined(macosx):
        check "(subpath \"/Applications\")" notin p

when defined(linux) or defined(macosx):
  import sandwall
  import std/posix

  proc runScenario(name: string; body: proc(): bool): bool =
    ## Fork a child to run `body` (which applies Landlock and tests an
    ## expectation), wait for it, return whether the child exited 0.
    ##
    ## Caveat: the child runs Nim code in a forked copy of this multithreaded
    ## test process. Strictly, only async-signal-safe calls are valid between
    ## fork and exec in a multithreaded program. These tests get away with it
    ## because the child does little before `_exit`; this is a test-only
    ## convenience, not the pattern to copy for real sandboxing. For real
    ## commands use `forkNimbox` + `exec` (which replaces the image) or the
    ## `sandwall restrict ... -- CMD` CLI.
    let pid = forkNimbox()
    if pid == 0:
      var ok = false
      try: ok = body()
      except CatchableError: ok = false
      exitnow(if ok: 0 else: 1)
    result = int(wait(pid)) == 0

  suite "sandwall library (fork + restrict + exec)":
    test "restrict blocks writes outside allowed path":
      let a = tempDir("lib-a")
      let d = tempDir("lib-d")
      let ok = runScenario("rw") do () -> bool:
        restrict([a], read = systemReadDirs())
        writeFile(a / "ok.txt", "ok")
        if not fileExists(a / "ok.txt"): return false
        var raised = false
        try: writeFile(d / "bad.txt", "bad")
        except CatchableError: raised = true
        raised and not fileExists(d / "bad.txt")
      check: ok

    test "child of restricted process inherits the domain":
      let a = tempDir("inh-a")
      let d = tempDir("inh-d")
      let ok = runScenario("inh") do () -> bool:
        restrict([a], read = systemReadDirs())
        # spawn a child (sh) that tries to write outside; must be blocked
        let rc = execShellCmd("echo bad > " & d / "child.txt")
        # sh returns nonzero when redirect fails
        not fileExists(d / "child.txt")
      check: ok

    when defined(linux):
      # Landlock layers domains: each restrict() intersects with the
      # previous, so a second call tightens. Seatbelt is one-shot per
      # process (sandbox_init fails EPERM on re-init), so this
      # semantics test is Linux-only.
      test "successive restrict calls only tighten":
        let a = tempDir("tight-a")
        let b = tempDir("tight-b")
        let ok = runScenario("tight") do () -> bool:
          restrict([a, b], read = systemReadDirs())
          writeFile(a / "a1.txt", "a")
          writeFile(b / "b1.txt", "b")
          restrict([a], read = systemReadDirs())
          writeFile(a / "a2.txt", "a2")
          # b is now denied by the second domain
          var raised = false
          try: writeFile(b / "b2.txt", "b2")
          except CatchableError: raised = true
          raised and fileExists(a / "a2.txt")
        check: ok

      test "rule on a path that cannot open O_RDONLY is kept":
        # openPath must reference the rule path with O_PATH, not O_RDONLY:
        # a write-only file (like /dev/tty without a controlling terminal,
        # which ENXIOs) made add_rule fail, and the swallowed error dropped the
        # rule entirely.
        let p = tempDir("wo") / "secret"
        writeFile(p, "x")
        setFilePermissions(p, {fpUserWrite})
        let ok = runScenario("wo") do () -> bool:
          restrict(@[p], read = systemReadDirs())
          let fd = posix.open(p.cstring, posix.O_WRONLY)
          if fd >= 0:
            discard posix.close(fd)
            return true
          false
        check: ok

      test "includeBaseline = false enforces strictly caller-supplied paths":
        let a = tempDir("nobase-a")
        let deniedEtc = runScenario("nobase-deny-etc") do () -> bool:
          restrict([a], read = [], includeBaseline = false)
          try:
            discard readFile("/etc/hosts")
            false
          except CatchableError:
            true
        check: deniedEtc
        let allowedEtc = runScenario("nobase-allow-etc") do () -> bool:
          restrict([a], read = ["/etc"], includeBaseline = false)
          try:
            discard readFile("/etc/hosts")
            true
          except CatchableError:
            false
        check: allowedEtc

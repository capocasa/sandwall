## Unit tests for the policy DSL: parsing, classification, cascade,
## checkPath, resolve, render. Pure logic, no sandboxing involved.

import std/[os, strutils, unittest]
when not defined(windows):
  import std/posix
import sandwall/rules

const proj = when defined(windows): r"C:\work\proj" else: "/work/proj"

suite "target classification":
  test "absolute paths":
    check classifyTarget("/home/carlo") == rkPath
    check classifyTarget("/") == rkPath
  test "windows drive, UNC, and all-drives paths":
    check classifyTarget("C:\\Users\\x") == rkPath
    check classifyTarget("c:/work") == rkPath
    check classifyTarget("*:\\") == rkPath
    check classifyTarget("*:/") == rkPath
    check classifyTarget("*:") == rkPath
    check classifyTarget("\\\\server\\share") == rkPath
    check classifyTarget("\\") == rkPath
    check classifyTarget("\\c\\Tools") == rkPath
  test "tilde and relative":
    check classifyTarget("~/.config") == rkPath
    check classifyTarget("~\\.config") == rkPath
    check classifyTarget("./foo") == rkPath
    check classifyTarget(".\\foo") == rkPath
    check classifyTarget(".") == rkPath
    check classifyTarget("") == rkPath
  test "bare words are hosts, never paths":
    # ./foo is the only relative path form; a bare word classifies as
    # a host and invalid ones are dropped by parseHost, never re-read
    # as paths
    check classifyTarget("foo") == rkHost
    check classifyTarget("src/main.nim") == rkHost
    check classifyTarget("a b") == rkHost
  test "hosts":
    check classifyTarget("api.stripe.com") == rkHost
    check classifyTarget("1.2.3.4") == rkHost
    check classifyTarget("::1") == rkHost
    check classifyTarget("*") == rkHost
    check classifyTarget("localhost") == rkHost
    # bad targets still classify as hosts; parseHost drops them
    check classifyTarget("bad host!") == rkHost
    check classifyTarget("999.1.1.1") == rkHost

suite "host parsing":
  test "bare hostname, all ports":
    let (h, p) = parseHost("api.stripe.com")
    check h == "api.stripe.com" and p == 0
  test "hostname with port":
    let (h, p) = parseHost("api.stripe.com:443")
    check h == "api.stripe.com" and p == 443
  test "ipv4":
    let (h, p) = parseHost("10.0.0.1")
    check h == "10.0.0.1" and p == 0
    let (h2, p2) = parseHost("10.0.0.1:8080")
    check h2 == "10.0.0.1" and p2 == 8080
  test "ipv6 bare and bracketed":
    let (h, p) = parseHost("::1")
    check h == "::1" and p == 0
    let (h2, p2) = parseHost("[::1]:9090")
    check h2 == "::1" and p2 == 9090
  test "star":
    let (h, p) = parseHost("*")
    check h == "*" and p == 0
  test "garbage rejected":
    expect ValueError: discard parseHost("bad host!")
    expect ValueError: discard parseHost("host:notaport")
    expect ValueError: discard parseHost("host:99999")
    expect ValueError: discard parseHost("999.1.1.1")
    expect ValueError: discard parseHost("-leading-dash.com")
    expect ValueError: discard parseHost("")

suite "path parsing":
  test "bare code means project dir":
    let p = parsePolicy("allow\n", proj)
    check p.len == 1
    check p[0].kind == rkPath
    check p[0].access == akWritable
    check p[0].path == proj.normalizedPath
  test "arbitrary whitespace between verb and target":
    let p = parsePolicy("deny\t\t/secret\n  allow    /tmp\n", proj)
    check p.len == 2
    check p[0].access == akDeny
    check p[1].access == akWritable
  test "host starting with a verb parses as host, not verb+rest":
    let p = parsePolicy("deny.corp.internal\nreadout.example.com\n", proj)
    check p.len == 2
    check p[0].kind == rkHost and p[0].host == "deny.corp.internal"
    check p[1].kind == rkHost and p[1].host == "readout.example.com"
  test "relative resolves against project dir":
    let p = parsePolicy("readonly ./src\n", proj)
    check p[0].access == akReadOnly
    check p[0].path == (proj / "src").normalizedPath
  test "bare relative resolves against project dir":
    let p = parsePolicy("allow src/foo\ndeny .git\n", proj)
    check p.len == 1
    # src/foo is a bare word: a host (and an invalid one, dropped),
    # never a project-relative path. .git is the ./ path form.
    check p[0].path == (proj / ".git").normalizedPath
  test "bare words are hosts, not paths":
    let p = parsePolicy("allow out\n", proj)
    check p.len == 1 and p[0].kind == rkHost and p[0].host == "out"
    check parsePolicy("allow src/foo\n", proj).len == 0  # invalid host
  test "bad dotted host is dropped, not turned into a path":
    check parsePolicy("allow 999.1.1.1\n", proj).len == 0
  test "absolute kept, cleaned":
    when not defined(windows):
      let p = parsePolicy("deny /tmp/../etc\n", proj)
      check p[0].path == "/etc"
  test "comments, blanks, garbage skipped":
    let p = parsePolicy("# note\n\nallow /tmp\nallow bad host!\n", proj)
    check p.len == 1
    check p[0].path == (when defined(windows): "\\tmp" else: "/tmp")

suite "checkPath":
  const text = "deny /\nallow /tmp/\nallow ./\nreadonly /var/\n"
  let pol = parsePolicy(text, proj)
  test "last covering rule wins":
    check pol.checkPath((proj / "main.nim").normalizedPath) == akWritable
    when not defined(windows):
      check pol.checkPath("/tmp/x") == akWritable
      check pol.checkPath("/var/log") == akReadOnly
      check pol.checkPath("/etc/passwd") == akDeny
  test "deny default for the unmentioned":
    let p2 = parsePolicy("allow ./\n", proj)
    when not defined(windows):
      check p2.checkPath("/elsewhere") == akDeny
  test "later deny overrides earlier allow":
    let p3 = parsePolicy("allow /a\ndeny /a\n", proj)
    when not defined(windows):
      check p3.checkPath("/a/f") == akDeny
  test "host rules never affect paths":
    let p4 = parsePolicy("allow example.com\n", proj)
    when not defined(windows):
      check p4.checkPath("/anything") == akDeny

suite "one-level rules (no trailing separator)":
  # A rule written without the trailing separator covers its target and
  # the entries directly inside it; one written with it covers the whole
  # subtree. These are the worked examples from the manual, in order:
  # `ask /` + `deny ~` denies the home dir itself while the directories
  # in it stay merely unmentioned (ask); `ask /` + `deny ~/` denies the
  # whole tree; `ask /` + `allow ~` lets a tool read the files sitting in
  # the home dir without granting what is behind its subdirectories.
  let home = getHomeDir().normalizedPath
  test "deny ~ closes the home dir, not the directories in it":
    let pol = parsePolicy("ask /\ndeny ~\n", proj)
    check pol.checkPath(home) == akDeny
    check pol.checkPath(home / "vault" / "x") == akAsk
  test "deny ~/ closes the home dir and everything under it":
    let pol = parsePolicy("ask /\ndeny ~/\n", proj)
    check pol.checkPath(home) == akDeny
    check pol.checkPath(home / "vault") == akDeny
    check pol.checkPath(home / "vault" / "x") == akDeny
  test "allow ~ grants the files in the home dir, not its directories":
    let pol = parsePolicy("ask /\nallow ~\n", proj)
    check pol.checkPath(home) == akWritable
    check pol.checkPath(home / "notes.txt") == akWritable
    check pol.checkPath(home / "later.txt") == akWritable  # yet to exist
  test "an existing directory in the target stays out of a one-level rule":
    when defined(posix) and not defined(windows):
      let base = getTempDir() / ("sandwall-onelevel-" & $getCurrentProcessId())
      createDir(base)
      writeFile(base / "file.txt", "x")
      createDir(base / "sub")
      writeFile(base / "sub" / "deep.txt", "x")
      let allowed = parsePolicy("ask /\nallow " & base & "\n", proj)
      check allowed.checkPath(base) == akWritable
      check allowed.checkPath(base / "file.txt") == akWritable
      check allowed.checkPath(base / "sub") == akAsk
      check allowed.checkPath(base / "sub" / "deep.txt") == akAsk
      let denied = parsePolicy("ask /\ndeny " & base & "\n", proj)
      check denied.checkPath(base) == akDeny
      check denied.checkPath(base / "file.txt") == akDeny
      check denied.checkPath(base / "sub") == akAsk
      check denied.checkPath(base / "sub" / "deep.txt") == akAsk
      let tree = parsePolicy("ask /\nallow " & base & "/\n", proj)
      check tree.checkPath(base / "sub" / "deep.txt") == akWritable
      removeDir(base)
  test "`.` and `./`, and the bare access word":
    when not defined(windows):
      let bare = parsePolicy("allow\n", proj)
      check bare.checkPath((proj / "f").normalizedPath) == akWritable
      check bare.checkPath((proj / "sub" / "f").normalizedPath) == akDeny
      let dot = parsePolicy("allow .\n", proj)
      check dot.checkPath((proj / "f").normalizedPath) == akWritable
      check dot.checkPath((proj / "sub" / "f").normalizedPath) == akDeny
      let tree = parsePolicy("allow ./\n", proj)
      check tree.checkPath((proj / "sub" / "f").normalizedPath) == akWritable
  test "isImmediateChild":
    when not defined(windows):
      check isImmediateChild("/a/b", "/a")
      check not isImmediateChild("/a/b/c", "/a")
      check not isImmediateChild("/a", "/a")
      check isImmediateChild("/etc", "/")
      check not isImmediateChild("/etc/passwd", "/")
      check not isImmediateChild("/ab/c", "/a")
  test "resolve keeps one-level roots out of the subtree lists":
    let r = parsePolicy("allow ~\nreadonly /opt\nallow ./src/\n", proj).resolve()
    when not defined(windows):
      check r.writable == @[(proj / "src").normalizedPath]
      check r.writableSelf == @[home]
      check r.readonlySelf == @["/opt"]
      check r.readonly.len == 0
  test "the depth is part of a rule's identity":
    when defined(posix) and not defined(windows):
      let base = getTempDir() / ("sandwall-identity-" & $getCurrentProcessId())
      createDir(base)
      createDir(base / "nested")
      # `allow <dir>` and `allow <dir>/` say different things, so the
      # one-level rule is not collapsed into the subtree one.
      let r = parsePolicy("allow " & base & "\ndeny " & base &
                          "/nested/\nallow " & base & "/\n", proj).resolve()
      check r.writableSelf == @[base]
      check r.writable == @[base]
      check r.denied.len == 0
      # and a later one-level deny rides as a one-level deny, so the
      # backends do not mask a subtree the policy left open
      let r2 = parsePolicy("allow " & base & "/\ndeny " & base & "/nested\n",
                           proj).resolve()
      check r2.writable == @[base]
      check r2.denied.len == 0
      check r2.deniedSelf == @[base / "nested"]
      removeDir(base)
  test "selfEntries names the paths one level covers":
    when defined(posix) and not defined(windows):
      let base = getTempDir() / ("sandwall-onelevel-" & $getCurrentProcessId())
      createDir(base)
      writeFile(base / "file.txt", "x")
      createDir(base / "sub")
      writeFile(base / "sub" / "deep.txt", "x")
      let got = selfEntries(base)
      check base in got
      check (base / "file.txt") in got
      check (base / "sub") notin got
      check (base / "sub" / "deep.txt") notin got
      # a skip list keeps a later one-level deny narrow
      check (base / "file.txt") notin
        selfEntries(base, @[(base / "file.txt")])
      removeDir(base)
  test "renderPolicy and appendRule keep the separator":
    let s = renderPolicy(parsePolicy("allow ~\ndeny ~/\nallow .\nallow ./\n", proj), proj)
    const sep = when defined(windows): "\\" else: "/"
    check ("allow     ~\n") in s
    check ("deny      ~" & sep & "\n") in s
    check ("allow     .\n") in s
    check ("allow     ." & sep & "\n") in s
  test "appendRule keeps the depth the caller wrote":
    let f = getTempDir() / "sandwall-test-depth"
    const sep = when defined(windows): "\\" else: "/"
    writeFile(f, "")
    check appendRule(f, "~/dl" & sep, akWritable, proj)
    check appendRule(f, "~/dl", akReadOnly, proj)
    # same path, different depth: two rules, neither clobbering the other
    check readFile(f) ==
      "allow ~" & sep & "dl" & sep & "\nreadonly ~" & sep & "dl\n"
    # flipping one depth leaves the other alone
    check appendRule(f, "~/dl" & sep, akDeny, proj)
    check readFile(f) ==
      "readonly ~" & sep & "dl\ndeny ~" & sep & "dl" & sep & "\n"
    removeFile(f)

suite "resolve":
  test "writable/readonly split, denies dropped":
    let pol = parsePolicy("allow /a/\nreadonly /b/\ndeny /c/\nallow /a/\ndeny /b/\n", proj)
    let r = pol.resolve()
    when not defined(windows):
      check r.writable == @["/a"]
      check r.readonly.len == 0
  test "host rules pass through, last-wins per host:port key":
    let pol = parsePolicy("allow a.com\ndeny a.com\nallow b.com:443\nallow a.com:80\n", proj)
    let r = pol.resolve()
    check r.hosts.len == 3
    check r.hosts[0].host == "a.com" and r.hosts[0].port == 0
    check r.hosts[0].access == akDeny
    check r.hosts[1].host == "b.com" and r.hosts[1].port == 443
    check r.hosts[2].host == "a.com" and r.hosts[2].port == 80
  test "deny host rules survive resolve":
    let pol = parsePolicy("allow a.com\ndeny b.com\n", proj)
    let r = pol.resolve()
    check r.hosts.len == 2
    check r.hosts[0].access == akWritable
    check r.hosts[1].host == "b.com" and r.hosts[1].access == akDeny

suite "ask verb":
  test "parse and checkPath":
    let pol = parsePolicy("deny /\nallow /tmp/\nask /tmp/vault\n", proj)
    when not defined(windows):
      check pol.checkPath("/tmp/other") == akWritable
      check pol.checkPath("/tmp/vault/k") == akAsk
  test "ask under allow is denied as a one-level deny":
    when defined(posix) and not defined(windows):
      let base = getTempDir() / ("sandwall-ask-self-" & $getCurrentProcessId())
      createDir(base)
      createDir(base / "s")
      let pol = parsePolicy("allow " & base & "/\nask " & base & "/s\n", proj)
      let r = pol.resolve()
      check r.writable == @[base]
      check r.denied.len == 0
      check r.deniedSelf == @[base / "s"]
      # a one-level rule for a file is the plain path rule: there is no
      # second level to leave out
      let rf = parsePolicy("allow " & base & "/\nask " & base & "/k.txt\n",
                           proj).resolve()
      check rf.denied == @[base / "k.txt"]
      removeDir(base)
  test "later broader allow supersedes the ask mask":
    # checkPath answers by the last COVERING rule; resolve must agree or
    # the kernel backend masks a path the in-process gate allows.
    let pol = parsePolicy("allow /a/\nask /a/s\nallow /a/\n", proj)
    let r = pol.resolve()
    when not defined(windows):
      check r.writable == @["/a"]
      check r.denied.len == 0
      check r.deniedSelf.len == 0
  test "ask host rules are dropped (wall has no user to ask)":
    let pol = parsePolicy("ask vault.internal\n", proj)
    let r = pol.resolve()
    check r.hosts.len == 0
  test "render label":
    let pol = parsePolicy("ask ./vault\n", proj)
    const wantVault = when defined(windows): ".\\vault" else: "./vault"
    check ("ask       " & wantVault) in renderPolicy(pol, proj)
  test "appendRule writes the ask word and replaces an ask in place":
    let dir = getTempDir() / "sw-ask-append"
    createDir(dir)
    let f = dir / "policy"
    writeFile(f, "allow ./\nask ./vault\n")
    check appendRule(f, "./vault", akAsk, proj)
    let text = readFile(f)
    check text.count("vault") == 1
    const wantVault = when defined(windows): ".\\vault" else: "./vault"
    check text.strip.endsWith("ask " & wantVault)

suite "readask verb":
  test "parse and checkPath":
    let pol = parsePolicy("deny /\nallow /tmp/\nreadask /tmp/vault\n", proj)
    when not defined(windows):
      check pol.checkPath("/tmp/other") == akWritable
      check pol.checkPath("/tmp/vault/k") == akReadAsk
  test "reads as a readonly fence for the backends":
    when defined(posix) and not defined(windows):
      let base = getTempDir() / ("sandwall-readask-" & $getCurrentProcessId())
      createDir(base)
      createDir(base / "s")
      let r = parsePolicy("deny /\nreadask " & base & "/\n", proj).resolve()
      check r.readonly == @[base]
      let rs = parsePolicy("deny /\nreadask " & base & "\n", proj).resolve()
      check rs.readonlySelf == @[base]
      removeDir(base)
  test "readask host rules are dropped (wall has no user to ask)":
    let pol = parsePolicy("readask vault.internal\n", proj)
    check pol.resolve().hosts.len == 0
  test "render label":
    let pol = parsePolicy("readask ./vault\n", proj)
    const wantVault = when defined(windows): ".\\vault" else: "./vault"
    check ("readask   " & wantVault) in renderPolicy(pol, proj)
  test "appendRule writes the readask word and replaces one in place":
    let dir = getTempDir() / "sw-readask-append"
    createDir(dir)
    let f = dir / "policy"
    writeFile(f, "allow ./\nreadask ./vault\n")
    check appendRule(f, "./vault", akReadAsk, proj)
    let text = readFile(f)
    check text.count("vault") == 1
    const wantVault = when defined(windows): ".\\vault" else: "./vault"
    check text.strip.endsWith("readask " & wantVault)

suite "concatenated levels":
  # Cascade semantics are the consumer's job (3code concatenates its
  # levels and parses once); these tests pin the property that makes
  # that work: later text supersedes earlier text in one parse.
  test "later text supersedes earlier":
    let pol = parsePolicy("allow /shared\n" & "\n" & "deny /shared\nallow /repo\n", proj)
    when not defined(windows):
      check pol.checkPath("/shared/x") == akDeny
      check pol.checkPath("/repo/x") == akWritable
  test "later deny-slash resets earlier allows":
    let pol = parsePolicy("allow /\n" & "\n" & "deny /\nallow ./\n", proj)
    when not defined(windows):
      check pol.checkPath("/etc") == akDeny
      check pol.checkPath((proj / "f").normalizedPath) == akWritable

suite "render and append":
  test "hidden rules are enforced but not rendered":
    var pol = parsePolicy("allow ./\n", proj)
    pol.add Rule(access: akReadOnly, kind: rkPath, hidden: true,
                 path: (proj / ".sandbox").normalizedPath)
    pol.add Rule(access: akDeny, kind: rkPath, hidden: true,
                 path: (proj / "guarded").normalizedPath)
    check pol.checkPath((proj / ".sandbox").normalizedPath) == akReadOnly
    check pol.checkPath((proj / "guarded").normalizedPath) == akDeny
    check pol.checkPath((proj / "other").normalizedPath) == akWritable
    let s = renderPolicy(pol)
    check ".sandbox" notin s
    check "guarded" notin s
    check "allow" in s
    # Hidden rules survive resolve like any other.
    let r = pol.resolve()
    check (proj / ".sandbox").normalizedPath in r.readonly
    # A policy of only hidden rules renders as the empty policy.
    let onlyHidden = @[Rule(access: akReadOnly, kind: rkPath,
                            hidden: true,
                            path: (proj / ".sandbox").normalizedPath)]
    check renderPolicy(onlyHidden) == "(no sandbox rules)"

  test "render shows kinds and ports":
    let pol = parsePolicy("allow ./\nreadonly /lib\ndeny /secret\nallow a.com:443\nallow *\n", proj)
    let s = renderPolicy(pol)
    check "allow " in s and "readonly  " in s and "deny  " in s
    check "a.com:443" in s
    check "*\n" in s
  test "appendRule writes the literal target":
    let f = getTempDir() / "sandwall-test-policy"
    removeFile(f)
    check appendRule(f, "./src", akReadOnly)
    check appendRule(f, "", akWritable)
    check appendRule(f, "api.x.com:8443", akWritable)
    check readFile(f) == "readonly ./src\nallow\nallow api.x.com:8443\n"
    removeFile(f)

  test "appendRule moves an existing rule to the end":
    let f = getTempDir() / "sandwall-test-policy"
    writeFile(f, "# comment\nallow ./src\nreadonly /lib\n")
    check appendRule(f, "./src", akDeny)
    check readFile(f) == "# comment\nreadonly /lib\ndeny ./src\n"
    # flipping back strips the deny
    check appendRule(f, "./src", akWritable)
    check readFile(f) == "# comment\nreadonly /lib\nallow ./src\n"
    removeFile(f)

  test "appendRule host rules match on host:port, not the verb":
    let f = getTempDir() / "sandwall-test-policy"
    writeFile(f, "allow a.com:443\nallow a.com\ndeny b.com\n")
    # same host, different port: both rules survive
    check appendRule(f, "a.com:80", akDeny)
    check readFile(f) == "allow a.com:443\nallow a.com\ndeny b.com\ndeny a.com:80\n"
    # bare host strips the bare-host rule only
    check appendRule(f, "a.com", akDeny)
    check readFile(f) == "allow a.com:443\ndeny b.com\ndeny a.com:80\ndeny a.com\n"
    removeFile(f)

  test "appendRule leaves verb-prefix hosts and other paths alone":
    let f = getTempDir() / "sandwall-test-policy"
    writeFile(f, "deny.corp.internal\nallow ./src\nallow ./src2\n")
    check appendRule(f, "./src", akDeny)
    check readFile(f) == "deny.corp.internal\nallow ./src2\ndeny ./src\n"
    removeFile(f)

suite "contract and normalize":
  const
    relSep = when defined(windows): "\\" else: "/"
    relCur = "." & relSep
  test "contractPath":
    check contractPath((proj / "foo").normalizedPath, proj) == relCur & "foo"
    check contractPath((proj / "a" / "foo").normalizedPath, proj) ==
      relCur & "a" & relSep & "foo"
    check contractPath(proj.normalizedPath, proj) == "."
    check contractPath(proj.normalizedPath, proj, selfOnly = false) == relCur
    check contractPath((proj / ".git").normalizedPath, proj) == relCur & ".git"
    when not defined(windows):
      check contractPath("/etc/passwd", proj) == "/etc/passwd"
      let home = getHomeDir().normalizedPath
      check contractPath(home / "foo", proj) == "~/foo"
      check contractPath(home, proj) == "~"

  test "contractPath matches symlinked forms of the same dir":
    # macOS: getTempDir returns /var/... while getcwd resolves the
    # /private symlink; the two must contract to the same ./ form.
    when defined(posix) and not defined(windows):
      let base = getTempDir() / ("sandwall-contract-" & $getCurrentProcessId())
      createDir(base)
      let resolved = expandFilename(base)
      if resolved != base:
        check contractPath(base / "x", resolved) == "./x"
        check contractPath(resolved / "x", base) == "./x"
        # nonexistent tail still resolves through the existing prefix
        check contractPath(base / "missing" / "x", resolved) == "./missing/x"
      removeDir(base)

  test "renderPolicy contracts paths with projectDir":
    let pol = parsePolicy("allow\ndeny ./.git\nreadonly ~/x\nallow /etc\n", proj)
    let s = renderPolicy(pol, proj)
    check (relCur & ".git") in s
    check ("~" & relSep & "x") in s
    check proj notin s
    when not defined(windows):
      check "/etc" in s

  test "appendRule normalizes targets to the policy-file form":
    let f = getTempDir() / "sandwall-test-policy"
    removeFile(f)
    check appendRule(f, (proj / "src").normalizedPath, akReadOnly, proj)
    check appendRule(f, "./build", akWritable, proj)
    check readFile(f) ==
      "readonly " & relCur & "src\nallow " & relCur & "build\n"
    # absolute home target contracts to ~
    let home = getHomeDir().normalizedPath
    check appendRule(f, home / "dl", akDeny, proj)
    check readFile(f) ==
      "readonly " & relCur & "src\nallow " & relCur & "build\ndeny ~" & relSep & "dl\n"
    removeFile(f)

  test "appendRule dedupes ./foo and absolute forms":
    let f = getTempDir() / "sandwall-test-policy"
    writeFile(f, "# c\nallow ./src\nreadonly /lib\n")
    check appendRule(f, "./src", akDeny, proj)
    check readFile(f) == "# c\nreadonly /lib\ndeny " & relCur & "src\n"
    check appendRule(f, (proj / "src").normalizedPath, akWritable, proj)
    check readFile(f) == "# c\nreadonly /lib\nallow " & relCur & "src\n"
    # a pre-existing absolute rule in the file matches the same path
    writeFile(f, "deny " & (proj / "x").normalizedPath & "\n")
    check appendRule(f, "./x", akWritable, proj)
    check readFile(f) == "allow " & relCur & "x\n"
    # bare words are hosts: untouched by path logic, pass through
    check appendRule(f, "a.com:443", akWritable, proj)
    check "allow a.com:443" in readFile(f)
    removeFile(f)

  test "windows path consistency helpers (cross-platform)":
    check msysDrivePath("/c/Windows/System32") == "C:\\Windows\\System32"
    check msysDrivePath("\\d\\repos\\app") == "D:\\repos\\app"
    check msysDrivePath("/c") == "C:\\"
    check msysDrivePath("/c/") == "C:\\"
    check msysDrivePath("/") == "/"
    check msysDrivePath("/dev/null") == "/dev/null"
    check msysDrivePath("\\Users\\me") == "\\Users\\me"
    check msysDrivePath("\\\\server\\share") == "\\\\server\\share"
    check msysDrivePath("C:\\Windows") == "C:\\Windows"
    check toMsysDrivePath("C:\\Windows\\System32") == "/c/Windows/System32"
    check toMsysDrivePath("d:/repos/app") == "/d/repos/app"
    check toMsysDrivePath("C:\\") == "/c/"
    check toMsysDrivePath("C:") == "/c/"
    check toMsysDrivePath("\\\\server\\share") == ""
    check toMsysDrivePath("/tmp/x") == ""
    check isWinAllDrivesTarget("*:\\")
    check isWinAllDrivesTarget("*:/")
    check isWinAllDrivesTarget("*:")
    check not isWinAllDrivesTarget("*")
    check not isWinAllDrivesTarget("C:\\")
    check not isWinAllDrivesTarget("/")
    let wproj = "C:\\Users\\Admin\\work\\proj"
    let whome = "C:\\Users\\Admin\\"
    check formatWindowsPolicyPath("\\", wproj, whome) == "*:\\"
    check formatWindowsPolicyPath("/", wproj, whome) == "*:\\"
    check formatWindowsPolicyPath("*:\\", wproj, whome) == "*:\\"
    check formatWindowsPolicyPath(wproj, wproj, whome) == "."
    check formatWindowsPolicyPath(wproj, wproj, whome, selfOnly = false) == ".\\"
    check formatWindowsPolicyPath("c:\\users\\admin\\work\\proj\\vault\\k.txt", wproj, whome) ==
      ".\\vault\\k.txt"
    check formatWindowsPolicyPath("/c/users/admin/work/proj/vault/k.txt", wproj, whome) ==
      ".\\vault\\k.txt"
    check formatWindowsPolicyPath("C:\\Users\\Admin", wproj, whome) == "~"
    check formatWindowsPolicyPath("/c/users/admin/AppData/Local/Temp", wproj, whome) ==
      "~\\AppData\\Local\\Temp"
    check formatWindowsPolicyPath("c:/Windows/Temp/k.txt", wproj, whome) ==
      "C:\\Windows\\Temp\\k.txt"
    check formatWindowsPolicyPath("/d/repos/foo", wproj, whome) ==
      "D:\\repos\\foo"
    check formatWindowsPolicyPath("//nas/share/dir", wproj, whome) ==
      "\\\\nas\\share\\dir"
    check isFilesystemRoot("/")
    check isFilesystemRoot("")
    when not defined(windows):
      check not isFilesystemRoot("/tmp")

  when defined(windows):
    test "universal root `*:\\` and `/` cover Windows drive, UNC, and MSYS paths":
      check isPathUnder(r"C:\Users\admin\.ssh\id_ed25519", "/")
      check isPathUnder(r"C:\Users\admin\.ssh\id_ed25519", "\\")
      check isPathUnder(r"C:\Users\admin\.ssh\id_ed25519", r"*:\")
      check isPathUnder("/c/Users/admin/.ssh/id_ed25519", r"*:\")
      check isPathUnder(r"\\server\share\file.txt", "/")
      check isPathUnder(r"\\server\share\file.txt", r"*:\")
      check isPathUnder("/", "/")
      check isPathUnder(r"*:\", "/")
      check not isPathUnder(r"relative\path", "/")
      check not isPathUnder(r"relative\path", r"*:\")
      check not isPathUnder("\\", r"C:\proj")
      check isPathUnder(r"c:\proj\sub\a.txt", r"C:\proj")
      check isPathUnder("/c/proj/sub/a.txt", r"C:\proj")
      check not isPathUnder(r"C:\proj2\a.txt", r"C:\proj")
      let rs = parsePolicy("ask *:\\\nallow .\\\n", r"C:\proj")
      check rs.checkPath("/") == akAsk
      check rs.checkPath(r"*:\") == akAsk
      check rs.checkPath(r"C:\Users\admin\.ssh\id_ed25519") == akAsk
      check rs.checkPath("/c/Users/admin/.ssh/id_ed25519") == akAsk
      check rs.checkPath(r"\\nas\share\file.txt") == akAsk
      check rs.checkPath(r"C:\proj\file.txt") == akWritable
      let res = parsePolicy("allow *:\\\ndeny C:/priv\n", r"C:\proj").resolve()
      check r"C:\priv" in res.denied

    test "parsePolicy, resolve, renderPolicy, and appendRule handle Windows spellings":
      let raw = """
# Windows policy
ask *:\
allow ~\AppData\Local\Temp
allow /c/Tools/Nim
deny c:\tools\nim
deny \\nas\share\secrets
allow .\
allow github.com:443
allow *
"""
      let pol = parsePolicy(raw, r"C:\work\proj")
      check pol.len == 8
      check pol[0].kind == rkPath and pol[0].path == "\\" and pol[0].access == akAsk
      check pol[2].kind == rkPath and pol[2].path == r"C:\Tools\Nim"
      check pol[3].kind == rkPath and pol[3].path == r"C:\tools\nim"
      check pol[4].kind == rkPath and pol[4].path == r"\\nas\share\secrets"
      check pol[5].kind == rkPath and pol[5].path == r"C:\work\proj"
      check pol[6].kind == rkHost and pol[6].host == "github.com" and pol[6].port == 443
      check pol[7].kind == rkHost and pol[7].host == "*" and pol[7].port == 0
      # Case-insensitive collapse in resolve: allow /c/Tools/Nim + deny c:\tools\nim
      let res = pol.resolve()
      check r"C:\Tools\Nim" notin res.writable
      check r"C:\tools\nim" notin res.writable
      check r"C:\work\proj" in res.writable
      # renderPolicy emits native Windows forms including *:\ and .\
      let rendered = renderPolicy(pol, r"C:\work\proj")
      check "ask       *:\\\n" in rendered
      check "allow     .\\\n" in rendered
      check "deny      \\\\nas\\share\\secrets\n" in rendered
      # replaceAccess / appendRule match case-insensitively and across *:\ vs /
      let f = getTempDir() / "sandwall-win-dedup-policy"
      writeFile(f, "deny /\nallow /c/Tools/Nim\n")
      check appendRule(f, r"*:", akAsk, r"C:\work\proj")
      check appendRule(f, r"c:\tools\nim", akDeny, r"C:\work\proj")
      let text = readFile(f)
      check text == "ask *:\\\ndeny C:\\tools\\nim\n"
      removeFile(f)
      # isFilesystemRoot on Windows
      check isFilesystemRoot("\\")
      check isFilesystemRoot("/")
      check isFilesystemRoot(r"*:\")
      check isFilesystemRoot(r"C:\")
      check isFilesystemRoot("c:")
      check isFilesystemRoot(r"\\host\share")
      check isFilesystemRoot("//host/share")
      check not isFilesystemRoot(r"C:\Users")
      check not isFilesystemRoot(r"\\host\share\sub")

# ------------------------------------------------------- dynamic directories

proc withEnvVars(keys: openArray[string]; values: openArray[string];
                 body: proc()) =
  ## Run `body` with `keys` set to `values` (an empty value unsets), then
  ## put every one of them back the way it was.
  var saved: seq[string]
  for k in keys: saved.add getEnv(k)
  try:
    for i, k in keys:
      if values[i].len > 0: putEnv(k, values[i])
      else: delEnv(k)
    body()
  finally:
    for i, k in keys:
      if saved[i].len > 0: putEnv(k, saved[i])
      else: delEnv(k)

suite "dynamic directory tokens ($var)":
  let home = getHomeDir().normalizedPath
  let xdgKeys = @["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
                  "XDG_STATE_HOME"]
  const noXdg = @["", "", "", ""]

  test "known tokens are paths, never hosts":
    check DynamicVars == @["tmp", "usertmp", "config", "data", "cache",
                           "state", "bin", "repo"]
    for t in ["$tmp", "$usertmp", "$config", "$data", "$cache", "$state",
              "$bin", "$repo", "$cache/pip", "$repo/build", "$config\\git",
              "$unknown", "$", "$TMP", "$tmpdir"]:
      check classifyTarget(t) == rkPath

  test "split gives the token name and the subpath":
    check splitDynamicTarget("$cache") == (isDyn: true, name: "cache", tail: "")
    check splitDynamicTarget("$cache/pip") ==
      (isDyn: true, name: "cache", tail: "pip")
    check splitDynamicTarget("$config\\git") ==
      (isDyn: true, name: "config", tail: "git")
    check splitDynamicTarget("$tmpdir") ==
      (isDyn: true, name: "tmpdir", tail: "")
    check splitDynamicTarget("$") == (isDyn: true, name: "", tail: "")
    check splitDynamicTarget("./x") == (isDyn: false, name: "", tail: "")

  test "$tmp and $usertmp resolve to the OS temp dirs":
    check resolveDynamicDir("tmp", proj) == getTempDir().normalizedPath
    check resolveDynamicDir("usertmp", proj) == getUserTempDir().normalizedPath
    when not defined(windows):
      withEnvVars(["TMPDIR"], ["/tmp/custom-tmpdir"], proc() =
        check resolveDynamicDir("tmp", proj) == "/tmp/custom-tmpdir"
        check getUserTempDir() == "/tmp/custom-tmpdir")
    when defined(windows):
      let localAppData = getEnv("LOCALAPPDATA")
      withEnvVars(["LOCALAPPDATA"], [""], proc() =
        check getUserTempDir() == getTempDir().normalizedPath)
      if localAppData.len > 0:
        check getUserTempDir() == (localAppData / "Temp").normalizedPath
    elif defined(macosx):
      check getUserTempDir() == getTempDir().normalizedPath
    else:
      # Linux: $TMPDIR, else /tmp/user/<uid> when that is a real directory
      # owned by the user, else /tmp.
      withEnvVars(["TMPDIR"], [""], proc() =
        let perUser = "/tmp/user" / $getuid()
        let want =
          if isOwnedRealDir(perUser, getuid().int): perUser
          else: getTempDir().normalizedPath
        check getUserTempDir() == want)
  when not defined(windows) and not defined(macosx):
    # `getTempDir()` on macOS is `/var/folders/...` and `/var` is a
    # symlink to `/private/var`, so every path there has a symlinked
    # component; `getUserTempDir` never reaches this check on macOS.
    test "isOwnedRealDir rejects symlinks, non-dirs, other owners":
      let base = getTempDir() / ("sandwall-owned-" & $getCurrentProcessId())
      createDir(base)
      defer: removeDir(base)
      let mine = base / "mine"
      createDir(mine)
      check isOwnedRealDir(mine, getuid().int)
      writeFile(base / "file.txt", "x")
      check not isOwnedRealDir(base / "file.txt", getuid().int)
      check not isOwnedRealDir(mine, getuid().int + 1)
      createSymlink(mine, base / "link")
      check not isOwnedRealDir(base / "link", getuid().int)
      check not isOwnedRealDir(base / "missing", getuid().int)
      check not isOwnedRealDir("relative/x", getuid().int)

  test "$bin is ~/.local/bin everywhere":
    check resolveDynamicDir("bin", proj) == home / ".local" / "bin"

  test "per-user dirs follow the OS defaults":
    withEnvVars(xdgKeys, noXdg, proc() =
      when defined(windows):
        let appData = getEnv("APPDATA")
        let localAppData = getEnv("LOCALAPPDATA")
        if appData.len > 0:
          check resolveDynamicDir("config", proj) == appData.normalizedPath
        else:
          check resolveDynamicDir("config", proj) ==
            home / "AppData" / "Roaming"
        if localAppData.len > 0:
          check resolveDynamicDir("data", proj) == localAppData.normalizedPath
          check resolveDynamicDir("state", proj) == localAppData.normalizedPath
          check resolveDynamicDir("cache", proj) == localAppData / "Cache"
        else:
          check resolveDynamicDir("data", proj) ==
            home / "AppData" / "Local"
          check resolveDynamicDir("state", proj) ==
            home / "AppData" / "Local"
          check resolveDynamicDir("cache", proj) ==
            home / "AppData" / "Local" / "Cache"
      elif defined(macosx):
        const support = "Library/Application Support"
        check resolveDynamicDir("config", proj) == home / support
        check resolveDynamicDir("data", proj) == home / support
        check resolveDynamicDir("state", proj) == home / support
        check resolveDynamicDir("cache", proj) == home / "Library" / "Caches"
      else:
        check resolveDynamicDir("config", proj) == home / ".config"
        check resolveDynamicDir("data", proj) == home / ".local" / "share"
        check resolveDynamicDir("state", proj) == home / ".local" / "state"
        check resolveDynamicDir("cache", proj) == home / ".cache")

  test "XDG overrides win over the platform defaults":
    withEnvVars(xdgKeys,
                @["/xdg/config", "/xdg/data", "/xdg/cache", "/xdg/state"],
                proc() =
      check resolveDynamicDir("config", proj) == (when defined(windows):
        r"\xdg\config" else: "/xdg/config")
      check resolveDynamicDir("data", proj) == (when defined(windows):
        r"\xdg\data" else: "/xdg/data")
      check resolveDynamicDir("cache", proj) == (when defined(windows):
        r"\xdg\cache" else: "/xdg/cache")
      check resolveDynamicDir("state", proj) == (when defined(windows):
        r"\xdg\state" else: "/xdg/state"))

  test "unknown names and $repo outside git resolve to nothing":
    check resolveDynamicDir("nope", proj) == ""
    check resolveDynamicDir("", proj) == ""
    check resolveDynamicDir("tmpdir", proj) == ""
    var (ok, path) = expandDynamicPath("$nope", proj)
    check not ok and path == ""
    (ok, path) = expandDynamicPath("./x", proj)
    check ok and path == "./x"

  test "expandDynamicPath joins subpaths onto the base":
    let cacheDir = resolveDynamicDir("cache", proj)
    var (ok, path) = expandDynamicPath("$cache", proj)
    check ok and path == cacheDir
    (ok, path) = expandDynamicPath("$cache/pip/http", proj)
    check ok and path == cacheDir / "pip" / "http"
    (ok, path) = expandDynamicPath("$cache\\pip", proj)
    check ok and path == cacheDir / "pip"

  test "$repo finds the nearest .git ancestor":
    let base = getTempDir() / ("sandwall-dynrepo-" & $getCurrentProcessId())
    removeDir(base)
    createDir(base / "repo" / ".git")
    createDir(base / "repo" / "a" / "b" / "c")
    check findGitRepoRoot(base / "repo") == (base / "repo").normalizedPath
    check findGitRepoRoot(base / "repo" / "a" / "b" / "c") ==
      (base / "repo").normalizedPath
    check resolveDynamicDir("repo", base / "repo" / "a") ==
      (base / "repo").normalizedPath
    var (ok, path) = expandDynamicPath("$repo/build", base / "repo" / "a")
    check ok and path == (base / "repo" / "build").normalizedPath
    # a worktree/submodule has a `.git` FILE instead of a directory
    createDir(base / "wt")
    writeFile(base / "wt" / ".git", "gitdir: /somewhere/else\n")
    check findGitRepoRoot(base / "wt") == (base / "wt").normalizedPath
    removeDir(base)

  test "$repo outside any git repo drops the rule":
    let base = getTempDir() / ("sandwall-dynnogit-" & $getCurrentProcessId())
    removeDir(base)
    createDir(base / "sub")
    if findGitRepoRoot(base) == "":
      check resolveDynamicDir("repo", base / "sub") == ""
      let pol = parsePolicy("allow $repo\nallow ./\n", base / "sub")
      check pol.len == 1
      check pol[0].path == (base / "sub").normalizedPath
      # fail-closed: never a grant on the filesystem root or the cwd
      check pol.checkPath("/") == akDeny
      var (ok, path) = expandDynamicPath("$repo", base / "sub")
      check not ok and path == ""
    removeDir(base)

  test "parsePolicy resolves tokens and keeps the depth":
    let cacheDir = (when defined(windows):
        getEnv("LOCALAPPDATA", home / "AppData" / "Local") / "Cache"
      elif defined(macosx): home / "Library" / "Caches"
      else: home / ".cache")
    let pol = parsePolicy("allow $cache\nallow $cache/\ndeny $cache/pip/\n", proj)
    check pol.len == 3
    check pol[0].kind == rkPath and pol[0].path == cacheDir.normalizedPath
    check pol[0].selfOnly
    check not pol[1].selfOnly
    check pol[2].path == (cacheDir / "pip").normalizedPath
    check not pol[2].selfOnly
    # both separators spell the same subpath
    let sep = parsePolicy("allow $cache\\pip\n", proj)
    check sep.len == 1
    check sep[0].path == (cacheDir / "pip").normalizedPath

  test "bad tokens are skipped, never turned into root rules":
    for t in ["$tmpdir", "$cache2", "$", "$unknown", "$TMP", "$repo"]:
      let pol = parsePolicy("allow " & t & "\n", proj)
      check pol.len == 0
    check parsePolicy("allow $cache/\nallow $tmpdir\n", proj).len == 1

  test "checkPath and resolve narrow a token rule":
    let cacheDir = resolveDynamicDir("cache", proj)
    let pol = parsePolicy("allow $cache/\ndeny $cache/secret/\n", proj)
    check pol.checkPath(cacheDir / "pip" / "http") == akWritable
    check pol.checkPath(cacheDir / "secret" / "key") == akDeny
    let r = pol.resolve()
    check cacheDir in r.writable
    check (cacheDir / "secret") in r.denied

  test "replaceAccess matches a token against its resolved path":
    let cacheDir = resolveDynamicDir("cache", proj)
    let text = "allow " & cacheDir & "/\nreadonly ./x\n"
    check replaceAccess(text, "$cache/", "deny", proj) ==
      "readonly ./x\ndeny $cache/\n"
    check replaceAccess("deny $cache/\n", cacheDir & "/", "allow", proj) ==
      "allow " & cacheDir & "/\n"
    # depth stays part of the identity
    check replaceAccess("allow $cache\n", "$cache/", "deny", proj) ==
      "allow $cache\ndeny $cache/\n"
    # the policy-file spelling (`~/...` form) matches the token both ways
    withEnvVars(xdgKeys, noXdg, proc() =
      let cached = contractPath(resolveDynamicDir("cache", proj), proj,
                                selfOnly = false)
      check cached.startsWith("~")
      check replaceAccess("allow " & cached & "\n", "$cache/", "deny", proj) ==
        "deny $cache/\n"
      check replaceAccess("deny $cache/\n", cached, "allow", proj) ==
        "allow " & cached & "\n")

  test "unresolved tokens do not strip each other":
    let text = "allow $unknown1\nreadonly $unknown2/\n"
    let res = replaceAccess(text, "$unknown3", "deny", proj)
    check res == "allow $unknown1\nreadonly $unknown2/\ndeny $unknown3\n"
    check replaceAccess(text, "$unknown1", "deny", proj) ==
      "readonly $unknown2/\ndeny $unknown1\n"

  test "appendRule keeps the $var spelling":
    let f = getTempDir() / "sandwall-test-dynvar"
    removeFile(f)
    writeFile(f, "")
    check appendRule(f, "$cache/pip", akWritable, proj)
    check readFile(f) == "allow $cache/pip\n"
    # flipping a token rule keeps the token, not the resolved path
    check appendRule(f, "$cache/pip", akDeny, proj)
    check readFile(f) == "deny $cache/pip\n"
    removeFile(f)

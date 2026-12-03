## Shared path helpers used by every OS backend.
##
## Canonicalisation matters because both Landlock and Seatbelt match on
## literal path strings: a rule for `/tmp/foo` won't cover `/tmp/./foo` or
## `/private/tmp/foo` (the macOS symlink target). `normalize` resolves those
## so the backend sees one canonical form.

import std/[os, strutils]

proc normalize*(p: string): string =
  ## Absolute, symlink-resolved path. Falls back to the cleaned absolute
  ## path if the target does not exist yet (e.g. a path we intend to create).
  ## Symlinks must always be resolved, not just for existing paths: macOS
  ## /tmp and /var are symlinks into /private, and Seatbelt matches the
  ## canonical path only - a profile rule naming the symlink never fires.
  result = absolutePath(p).normalizedPath()
  try:
    let r = expandFilename(result)
    if r.len > 0: result = r
  except CatchableError:
    discard

proc isPathUnder*(path, root: string): bool =
  ## True when `path` equals or is nested under `root` (both cleaned
  ## absolute). Trailing separators are normalised so `/a/b` covers
  ## `/a/b/sub`. An empty `root` matches nothing. Lives here (not in
  ## rules) so the OS backends can use it without the rules cycle.
  ##
  ## On Windows, the portable policy root (`/` or `\`) covers every
  ## absolute path (drive-letter `C:\...`, UNC `\\...`, and POSIX-form
  ## `/...`), and matching is case-insensitive and separator-tolerant
  ## so `ask /`, `deny /`, and `allow /` work identically across OSes.
  if root.len == 0: return false
  when defined(windows):
    let p = path.replace('/', '\\')
    let r = root.replace('/', '\\')
    if r == "\\":
      return p.len > 0 and (p[0] == '\\' or (p.len >= 2 and p[1] == ':'))
    let pl = p.toLowerAscii
    let rl = r.toLowerAscii
    if pl == rl: return true
    pl.len > rl.len and pl.startsWith(rl) and
      (rl.endsWith('\\') or pl[rl.len] == '\\')
  else:
    if path == root: return true
    path.len > root.len and path.startsWith(root) and
      (root.endsWith(DirSep) or path[root.len] == DirSep)

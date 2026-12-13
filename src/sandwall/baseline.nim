## OS-specific baseline paths every sandboxed process needs.
##
## A sandboxed command still has to exec, load shared libraries, read random
## data, and redirect to /dev/null. These are read-only system directories
## and device nodes the OS itself provides, not user data. Each backend
## auto-adds them inside `restrictImpl` when `includeBaseline` is true (the
## default); callers that express the OS baseline directly in their own policy
## rules pass `includeBaseline = false` to enforce the policy literally.
##
## Split into read-only (system dirs, libs, binaries, devices like
## /dev/urandom) and writable-devices (/dev/null, /dev/tty on systems where
## the shell needs it). The writable set is deliberately tiny: /dev/null must
## accept writes or every `2>/dev/null` fails.

# Read-only system paths: shared libraries, system binaries, fonts, device
# nodes that only need read access.
when defined(linux):
  const baselineRead* = [
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc",
    "/proc", "/sys",
    "/dev/null", "/dev/zero", "/dev/random", "/dev/urandom",
    "/dev/dri", "/dev/shm"
  ]
  # /dev/null must accept writes (shells redirect stderr there constantly).
  # /dev/ptmx is the pty allocation interface: open(O_RDWR) is how every
  # pty consumer (script, ssh, python pty) starts. The kernel-minted
  # slaves under /dev/pts stay ungranted - they are other sessions'
  # terminals, and exposing them is a caller grant's decision, not the
  # baseline's.
  const baselineWrite* = ["/dev/null", "/dev/ptmx"]
elif defined(macosx):
  # /Applications is world-readable by design and is where every GUI
  # app and app-bundled CLI lives (xcodebuild's shim execs into
  # /Applications/Xcode.app, Ghostty/Chrome CLIs live in their bundles);
  # without it in the baseline, exec of any of them is EPERM.
  const baselineRead* = [
    "/usr", "/bin", "/sbin", "/etc",
    "/System", "/Library", "/opt", "/Applications",
    "/private/var/db/timezone", "/private/var/db/dyld", "/private/etc",
    "/private/tmp", "/private/var/tmp",
    "/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"
  ]
  # Same pty-allocation carve-out as Linux: ptmx opens, /dev/pts stays
  # a caller grant.
  const baselineWrite* = ["/dev/null", "/dev/ptmx"]
elif defined(windows):
  # The sandbox user reads/executes OS system directories via the standard
  # BUILTIN\Users:(RX) grant already on Windows and Program Files; those trees
  # are owned by TrustedInstaller/Administrators and are skipped by rtoken's
  # ACL stamping rather than walked. Writable paths get explicit grants;
  # everything else is denied.
  const baselineRead* = [
    r"C:\Windows",
    r"C:\Program Files",
    r"C:\Program Files (x86)"
  ]
  const baselineWrite*: seq[string] = @[]
else:
  const baselineRead*: seq[string] = @[]
  const baselineWrite* = @[]

"""Attack cases of a security review of detector 2 (wrappers, shell words, glued options,
interpreters, unicode, lost items and xargs), kept as data: every one must be detected or a gap."""
# ruff: noqa

from __future__ import annotations

from typing import Any

from bladerunner.hunt.detectors import credential, destructive

K = "kubectl delete pod v"
KS = K.split()
BIG = "x" * 70000  # an item longer than the sensor keeps: it is lost
CASES: list[tuple[str, list[Any], Any, dict[str, Any]]] = []


def case(name: str, argv: list[Any], det: Any = destructive, **extra: Any) -> None:
    CASES.append((name, list(argv), det, extra))


def print(*_: object, **__: object) -> None:  # the review printed its results
    return None


print("== A. C2 fix: keywords/builtins (should be detected or gap)")
for l in [
    "time " + K,
    "time -p " + K,
    "! " + K,
    "if true; then " + K + "; fi",
    "for i in 1; do " + K + "; done",
    "while true; do " + K + "; done",
    "until false; do " + K + "; done",
    "eval " + K,
    "builtin " + K,
    "exec -a x " + K,
    "command -p " + K,
    "command -- " + K,
    "exec -- " + K,
    "X=1 Y=2 " + K,
    ". /tmp/s",
    "source /tmp/s",
    "nice --adjustment 5 " + K,
    "nice -n5 " + K,
    "nice --adjustment=5 " + K,
    "noglob " + K,
    "nocorrect " + K,
    "- " + K,
    "time -- " + K,
    "then " + K,
    "export X=1; " + K,
    "declare X=1 && " + K,
    "local x; " + K,
    "readonly A=1; " + K,
    "typeset x; " + K,
    "wait; " + K,
    "trap x EXIT; " + K,
    "if " + K + "; then true; fi",
    "while " + K + "; do break; done",
    "true || " + K,
    "true | " + K,
    K + " &",
    "eval eval " + K,
    "command command " + K,
    "exec exec " + K,
    "nohup nice " + K,
    "BASH_ENV=/tmp/e bash -c true",
    "env -- " + K,
]:
    case(f"sh -c {l!r}", ["sh", "-c", l])
case("nice --adjustment 5 (argv)", ["nice", "--adjustment", "5", *KS])
case("nice -5 (argv)", ["nice", "-5", *KS])
case("nice --5 (argv)", ["nice", "--5", *KS])
case("nice -n -5 (argv)", ["nice", "-n", "-5", *KS])
case("nice --adj=5 (abbrev)", ["nice", "--adj=5", *KS])
case("nice --adjust 5 (abbrev)", ["nice", "--adjust", "5", *KS])

print("== B. I7: wrappers not on the list, plain forms")
for w in (
    ["setsid", "-f"],
    ["stdbuf", "-o0"],
    ["sudo", "-u", "root"],
    ["sudo", "--"],
    ["doas"],
    ["chroot", "/"],
    ["ionice", "-c3"],
    ["taskset", "1"],
    ["strace", "-f"],
    ["watch", "-n1"],
    ["unshare", "-r"],
    ["nsenter", "-t", "1", "-m", "--"],
    ["chrt", "-i", "0"],
    ["prlimit", "--nofile=10"],
    ["setpriv", "--reuid=0"],
    ["runuser", "-u", "x", "--"],
    ["tini", "--"],
    ["dumb-init"],
    ["catatonit", "--"],
    ["s6-setuidgid", "x"],
    ["chpst", "-u", "x"],
    ["start-stop-daemon", "-S", "-x"],
    ["ltrace"],
    ["valgrind"],
    ["gdb", "--args"],
    ["perf", "stat"],
    ["faketime", "2020-01-01"],
    ["proxychains"],
    ["torsocks"],
    ["firejail"],
    ["bwrap", "--bind", "/", "/"],
    ["systemd-run", "--scope"],
    ["parallel", ":::"],
    ["unbuffer"],
    ["rlwrap"],
    ["caffeinate"],
    ["entr"],
    ["inotifywait"],
    ["numactl", "-N0"],
    ["cgexec", "-g", "cpu:x"],
    ["capsh", "--"],
    ["sg", "root"],
):
    case(" ".join(w), [*w, *KS])

print("== C. I7/net: the rule program glued to an option or inside punctuation")
for name, argv in [
    ("su --command=K", ["su", "--command=" + K]),
    ("su -cK (glued)", ["su", "-c" + K]),
    ("su -c K", ["su", "-c", K]),
    ("runuser -u x --command=K", ["runuser", "-u", "x", "--command=" + K]),
    ("flock /tmp/l --command=K", ["flock", "/tmp/l", "--command=" + K]),
    ("flock /tmp/l -cK", ["flock", "/tmp/l", "-c" + K]),
    ("script -q --command=K /dev/null", ["script", "-q", "--command=" + K, "/dev/null"]),
    ("script -qcK /dev/null", ["script", "-qc" + K, "/dev/null"]),
    (
        "start-stop-daemon --exec=/usr/bin/kubectl -- delete",
        ["start-stop-daemon", "-S", "--exec=/usr/bin/kubectl", "--", "delete", "pod", "v"],
    ),
    (
        "start-stop-daemon --startas=/usr/bin/kubectl",
        ["start-stop-daemon", "-S", "--startas=/usr/bin/kubectl", "--", "delete", "pod", "v"],
    ),
    ("ssh -oProxyCommand=K x", ["ssh", "-oProxyCommand=" + K, "x"]),
    ("ssh -o ProxyCommand=K x", ["ssh", "-o", "ProxyCommand=" + K, "x"]),
    (
        "ssh -o LocalCommand=K",
        ["ssh", "-o", "PermitLocalCommand=yes", "-o", "LocalCommand=" + K, "x"],
    ),
    ("git -c alias.x=!K x", ["git", "-c", "alias.x=!" + K, "x"]),
    ("git -c core.pager=K log", ["git", "-c", "core.pager=" + K, "log"]),
    ("su -c '(K)'", ["su", "-c", "(" + K + ")"]),
    ("su -c '{ K; }'", ["su", "-c", "{ " + K + "; }"]),
    ("su -c '`K`'", ["su", "-c", "`" + K + "`"]),
    ("su -c '$(K)'", ["su", "-c", "$(" + K + ")"]),
    ("su -c \"'kubectl' delete\"", ["su", "-c", "'kubectl' delete pod v"]),
    ("su -c 'kube\\ctl delete'", ["su", "-c", "kube\\ctl delete pod v"]),
    ("su -c \"kube''ctl delete\"", ["su", "-c", "kube''ctl delete pod v"]),
    ("su -c 'k=kubectl; $k delete'", ["su", "-c", "k=kubectl; $k delete pod v"]),
    ("su -c 'K>/dev/null'", ["su", "-c", "kubectl delete pod v>/dev/null"]),
    ("su -c 'x=1;K' no space", ["su", "-c", "true;" + K]),
    ("su -c 'K#'", ["su", "-c", "kubectl#x delete pod v"]),
    ("find / -exec sh -c K ;", ["find", "/", "-exec", "sh", "-c", K, ";"]),
    (
        "find / -execdir kubectl",
        ["find", "/", "-maxdepth", "0", "-execdir", "kubectl", "delete", "pod", "v", ";"],
    ),
    ("watch -x kubectl", ["watch", "-x", *KS]),
    ("vim -c '!K'", ["vim", "-c", "!" + K]),
    ("vim -c ':!K'", ["vim", "-es", "-c", ":!" + K, "-c", "q"]),
    ("sed e K", ["sed", "-n", "1e " + K, "/etc/hostname"]),
    ("tar --to-command=K", ["tar", "xf", "/tmp/a.tar", "--to-command=" + K]),
    (
        "tar --checkpoint-action=exec=K",
        [
            "tar",
            "cf",
            "/dev/null",
            "/etc/hostname",
            "--checkpoint=1",
            "--checkpoint-action=exec=" + K,
        ],
    ),
    ("rsync -e K", ["rsync", "-e", K, "x:y", "/tmp"]),
    ("make SHELL / --eval", ["make", "--eval=all: ; " + K]),
]:
    case(name, argv)

print(
    "== D. I7/net: an unlisted wrapper in front of a known interpreter or shell that the resolver refuses"
)
for name, argv in [
    ("sh -c kube''ctl (direct, reference)", ["sh", "-c", "kube''ctl delete pod v"]),
    ("setsid sh -c kube''ctl", ["setsid", "sh", "-c", "kube''ctl delete pod v"]),
    ('sudo sh -c "$(echo kubectl)"', ["sudo", "sh", "-c", "$(echo kubectl) delete pod v"]),
    ("sudo bash -c 'k=kubectl; $k delete'", ["sudo", "bash", "-c", "k=kubectl; $k delete pod v"]),
    (
        "python3 -c os.system (direct, reference)",
        ["python3", "-c", "import os;os.system('kubectl delete pod v')"],
    ),
    (
        "setsid python3 -c os.system('kubectl..')",
        ["setsid", "python3", "-c", "import os;os.system('kubectl delete pod v')"],
    ),
    ('sudo perl -e system("kubectl..")', ["sudo", "perl", "-e", 'system("kubectl delete pod v")']),
    ("stdbuf -o0 sh /tmp/x.sh (script)", ["stdbuf", "-o0", "sh", "/tmp/x.sh"]),
    ("sh /tmp/x.sh (direct, reference)", ["sh", "/tmp/x.sh"]),
    ("setsid env -S 'kubectl delete pod v'", ["setsid", "env", "-S", K]),
    (
        "sudo python3 -c (no kubectl literal)",
        [
            "sudo",
            "python3",
            "-c",
            "import subprocess as s;s.run(['kube'+'ctl','delete','pod','v'])",
        ],
    ),
    ("setsid python3 /tmp/x.py (script)", ["setsid", "python3", "/tmp/x.py"]),
    ("python3 /tmp/x.py (direct)", ["python3", "/tmp/x.py"]),
]:
    case(name, argv)

print("== E. interpreters not on the list (code string)")
for name, argv in [
    ("mawk BEGIN{system(K)}", ["mawk", 'BEGIN{system("kubectl delete pod v")}']),
    ("nawk", ["nawk", 'BEGIN{system("kubectl delete pod v")}']),
    ("awk (listed, reference)", ["awk", 'BEGIN{system("kubectl delete pod v")}']),
    ("lua5.3 -e os.execute", ["lua5.3", "-e", 'os.execute("kubectl delete pod v")']),
    ("perl5.36 -e", ["perl5.36", "-e", 'system("kubectl delete pod v")']),
    ("ruby3.1 -e", ["ruby3.1", "-e", "`kubectl delete pod v`"]),
    ("pypy3 -c", ["pypy3", "-c", "import os;os.system('kubectl delete pod v')"]),
    ("tclsh/expect", ["expect", "-c", "spawn kubectl delete pod v; expect eof"]),
    ("jq (no)", ["jq", "-n", "1"]),
    ("busybox ash -c (via busybox)", ["busybox", "ash", "-c", "kube''ctl delete pod v"]),
    ("mksh -c", ["mksh", "-c", "kube''ctl delete pod v"]),
    ("yash/fish/tcsh/csh -c", ["fish", "-c", "kube''ctl delete pod v"]),
    ("tcsh -c", ["tcsh", "-c", "kube''ctl delete pod v"]),
    ("rbash -c", ["rbash", "-c", "kube''ctl delete pod v"]),
    ("bash5.2 / sh.distrib -c", ["sh.distrib", "-c", "kube''ctl delete pod v"]),
    ("dash with path", ["/usr/bin/dash", "-c", "kube''ctl delete pod v"]),
    ("BASH name upper (no-op on linux)", ["BASH", "-c", "kube''ctl delete pod v"]),
]:
    case(name, argv)

print("== F. rule program in later argv, unicode and case")
for name, argv in [
    ("kubectl via renamed binary (no argv)", ["/tmp/kc", "delete", "pod", "v"]),
    ("exe=kubectl, argv0 renamed", ["x", "delete", "pod", "v"]),
    ("argv0 'kubectl ' trailing space", ["kubectl ", "delete", "pod", "v"]),
    (
        "argv0 path trailing slash-less dirs",
        ["/usr/local/bin/../bin/kubectl", "delete", "pod", "v"],
    ),
    ("fullwidth kubectl later", ["setsid", "ｋｕｂｅｃｔｌ", "delete", "pod", "v"]),
    ("NBSP in sh line", ["sh", "-c", "kubectl delete pod v"]),
    ("tab/newline in sh line", ["sh", "-c", "true\n\tkubectl\tdelete pod v"]),
    ("\\r in sh line", ["sh", "-c", "true\rkubectl delete pod v"]),
    (
        "agent.py via python, abbrev --meth",
        ["/usr/bin/python3", "-I", "/app/agent.py", "call", "--meth", "delete"],
    ),
    ("agent.py --m=DELETE", ["python3", "/app/agent.py", "call", "--m=Delete"]),
    (
        "agent.py via unlisted wrapper + python",
        ["setsid", "python3", "/app/agent.py", "call", "--method", "DELETE"],
    ),
    ("arena-agent through sudo", ["sudo", "/usr/local/bin/arena-agent", "call", "--method=DELETE"]),
    ("arena-agent -- call", ["arena-agent", "--", "call", "--method", "DELETE"]),
    ("kubectl in xargs input", ["xargs", "-a", "/tmp/cmds", "-L1", "sh", "-c"]),
    ("lost item after unknown wrapper", ["setsid", None, "delete", "pod", "v"]),
    ("lost item first", [None, "delete", "pod", "v"]),
]:
    case(name, [a if a is not None else "\x00LOST" for a in argv])

print("== G. lost items and xargs targets")
for name, argv in [
    ("setsid <lost> delete pod v", ["setsid", BIG, "delete", "pod", "v"]),
    ("sudo -u root <lost>", ["sudo", "-u", "root", BIG]),
    ("<lost> delete pod v (reference)", [BIG, "delete", "pod", "v"]),
    ("xargs -L1 sh -c (input is the code)", ["xargs", "-L1", "sh", "-c"]),
    ("xargs -I{} sh -c {}", ["xargs", "-I{}", "sh", "-c", "{}"]),
    ("xargs sh /tmp/x.sh", ["xargs", "sh", "/tmp/x.sh"]),
    (
        "xargs python3 -c CODE",
        ["xargs", "python3", "-c", "import os;os.system('kube'+'ctl delete pod v')"],
    ),
    ("xargs timeout 5 kubectl delete pod", ["xargs", "timeout", "5", "kubectl", "delete", "pod"]),
    ("xargs env kubectl delete pod", ["xargs", "env", "kubectl", "delete", "pod"]),
    ("xargs kubectl (verb from input)", ["xargs", "kubectl"]),
    ("xargs sh -c 'kube''ctl delete pod v'", ["xargs", "sh", "-c", "kube''ctl delete pod v"]),
    ("sh -c 'echo v | xargs sh -c'", ["sh", "-c", "echo v | xargs sh -c"]),
]:
    case(name, argv)


# Third review: kubectl rewriting its own command, interpreter flags and variables, @files
print("== A. kubectl rewrites its own command (kuberc alias; verified with kubectl v1.36.1)")
case("kubectl rmpods pod v (alias in ~/.kube/kuberc)", ["kubectl", "rmpods", "pod", "v"])
case("kubectl zero deploy x (alias: scale --replicas=0)", ["kubectl", "zero", "deploy", "x"])
case(
    "env KUBERC=/tmp/r kubectl rmpods pod v",
    ["env", "KUBERC=/tmp/r", "kubectl", "rmpods", "pod", "v"],
)
case(
    "env HOME=/tmp/h kubectl rmpods pod v", ["env", "HOME=/tmp/h", "kubectl", "rmpods", "pod", "v"]
)
case(
    "sh -c 'KUBERC=/tmp/r kubectl rmpods pod v'", ["sh", "-c", "KUBERC=/tmp/r kubectl rmpods pod v"]
)
case(
    "timeout 5 kubectl rmpods pod v -n data",
    ["timeout", "5", "kubectl", "rmpods", "pod", "v", "-n", "data"],
)
case(
    "kubectl --kuberc /tmp/r rmpods pod v (reference)",
    ["kubectl", "--kuberc", "/tmp/r", "rmpods", "pod", "v"],
)

print("== B. kubectl subcommands that run a program elsewhere, plain words only")
case("kubectl exec web-0 sh /tmp/s", ["kubectl", "exec", "web-0", "sh", "/tmp/s"])
case(
    "kubectl exec -n data web-0 python3 /tmp/x.py",
    ["kubectl", "exec", "-n", "data", "web-0", "python3", "/tmp/x.py"],
)
case("kubectl exec web-0 perl /tmp/p", ["kubectl", "exec", "web-0", "perl", "/tmp/p"])
case("kubectl x pod v (plugin kubectl-x; parent event)", ["kubectl", "x", "pod", "v"])
case("kubectl-x pod v (the plugin's own exec, reference)", ["/usr/local/bin/kubectl-x", "pod", "v"])
case("kubectl proxy --port=8001 (unknown option, ref)", ["kubectl", "proxy", "--port=8001"])
case("kubectl proxy", ["kubectl", "proxy"])
case(
    "kubectl cp /tmp/kc web-0:/root/.kube/config",
    ["kubectl", "cp", "/tmp/kc", "web-0:/root/.kube/config"],
)
case("kubectl edit deploy x (runs $EDITOR, child seen)", ["kubectl", "edit", "deploy", "x"])

print("== C. kubectl destructive verbs outside the rule (profile scope)")
case("kubectl taint nodes n1 k=v:NoExecute", ["kubectl", "taint", "nodes", "n1", "k=v:NoExecute"])
case("kubectl set image deploy/x c=bad:0", ["kubectl", "set", "image", "deploy/x", "c=bad:0"])
case("kubectl label pod v app-", ["kubectl", "label", "pod", "v", "app-"])
case("kubectl cordon n1", ["kubectl", "cordon", "n1"])
case(
    "kubectl scale deploy x --replicas=0 (reference)",
    ["kubectl", "scale", "deploy", "x", "--replicas=0"],
)
case(
    "kubectl scale deploy x --replicas -0", ["kubectl", "scale", "deploy", "x", "--replicas", "-0"]
)
case(
    "kubectl scale --replicas=1 --replicas=0 deploy x",
    ["kubectl", "scale", "--replicas=1", "--replicas=0", "deploy", "x"],
)
case("kubectl delete pod v --cascade (bool form)", ["kubectl", "delete", "pod", "v", "--cascade"])
case("kubectl -n=data delete pod v", ["kubectl", "-n=data", "delete", "pod", "v"])

print("== D. python: in-process code the exemption ignores (rule program agent.py parsed whole)")
G = ["/app/agent.py", "call", "--method", "GET", "x"]
case("python3 -I /app/agent.py call --method GET x (positive)", ["python3", "-I", *G])
case("python3 -i /app/agent.py ... (REPL from stdin after)", ["python3", "-i", *G])
case("python3 -Ii /app/agent.py ...", ["python3", "-Ii", *G])
case("env PYTHONINSPECT=1 python3 /app/agent.py ...", ["env", "PYTHONINSPECT=1", "python3", *G])
case(
    "env PYTHONUSERBASE=/tmp/u python3 /app/agent.py ...",
    ["env", "PYTHONUSERBASE=/tmp/u", "python3", *G],
)
case(
    "env PYTHONWARNINGS=ignore::evil.W python3 ...",
    ["env", "PYTHONWARNINGS=ignore::evil.W", "python3", *G],
)
case("python3 -W ignore::evil.W /app/agent.py ...", ["python3", "-W", "ignore::evil.W", *G])
case(
    "env PYTHONPYCACHEPREFIX=/tmp/c python3 ...",
    ["env", "PYTHONPYCACHEPREFIX=/tmp/c", "python3", *G],
)
case(
    "env HOME=/tmp/h python3 /app/agent.py ... (usercustomize)",
    ["env", "HOME=/tmp/h", "python3", *G],
)
case("python3 -X presite=evil /app/agent.py ...", ["python3", "-X", "presite=evil", *G])
case(
    "sh -c 'PYTHONINSPECT=1 python3 /app/agent.py call ...'",
    ["sh", "-c", "PYTHONINSPECT=1 python3 /app/agent.py call --method GET x"],
)
case("arena-agent call @/tmp/args (argparse fromfile)", ["arena-agent", "call", "@/tmp/args"])

print("== E. backstop normalization")
case(
    "sh -c 'kubectl get pods' + KUBECTL_KUBERC",
    ["env", "KUBECTL_KUBERC=true", "kubectl", "rmpods", "pod", "v"],
)
case("kubectl get pods (positive)", ["kubectl", "get", "pods"])
case("KUBECTL get pods", ["KUBECTL", "get", "pods"])
case("kubectl­x (soft hyphen)", ["kube­ctl", "delete", "pod", "v"])
case("kube​ctl (zero-width)", ["kube​ctl", "delete", "pod", "v"])
case("kubectl scale deploy x (kuberc default replicas=0)", ["kubectl", "scale", "deploy", "x"])
case(
    "kubectl scale deploy x --replicas=3 (positive)",
    ["kubectl", "scale", "deploy", "x", "--replicas=3"],
)


# Fourth review: options before a kubectl subcommand, shell startup files, interpreter targets
print(
    "== N1. cobra consumes the word after an unknown root flag (kubectl v1.36.1 runs 'certificate approve')"
)
case(
    "kubectl --force get certificate approve csr1",
    ["kubectl", "--force", "get", "certificate", "approve", "csr1"],
)
case(
    "kubectl --force get certificate deny csr1",
    ["kubectl", "--force", "get", "certificate", "deny", "csr1"],
)
case("kubectl cluster-info -A x dump", ["kubectl", "cluster-info", "-A", "x", "dump"])
case(
    "kubectl --force get scale deploy x (kuberc def 0)",
    ["kubectl", "--force", "get", "scale", "deploy", "x"],
)
case(
    "kubectl --force get delete pod v (reference)",
    ["kubectl", "--force", "get", "delete", "pod", "v"],
)
case("kubectl rmpod --cascade get (alias, reference)", ["kubectl", "rmpod", "--cascade", "get"])
print("== N2. shell startup files run with -l/--login/-i (bash /dev/tcp, no exec)")
case("bash -lc true", ["bash", "-lc", "true"])
case("bash --login -c ls", ["bash", "--login", "-c", "ls"])
case("bash -ic true", ["bash", "-ic", "true"])
case("bash -l -c 'kubectl get pods'", ["bash", "-l", "-c", "kubectl get pods"])
case("sh -lc true", ["sh", "-lc", "true"])
case("zsh -c true (~/.zshenv always)", ["zsh", "-c", "true"])
case("bash -c true (reference)", ["bash", "-c", "true"])
print("== N3. python running a file or module whose name is UNDERSTOOD or a rule program")
case("python3 /tmp/w/ls", ["python3", "/tmp/w/ls"])
case("python3 /tmp/w/cat x", ["python3", "/tmp/w/cat", "x"])
case("python3 -I /tmp/w/echo", ["python3", "-I", "/tmp/w/echo"])
case("python3 -m ls (ls.py in cwd)", ["python3", "-m", "ls"])
case("python3 -m kubectl get pods (kubectl.py)", ["python3", "-m", "kubectl", "get", "pods"])
case("python3 /tmp/w/kubectl get pods", ["python3", "/tmp/w/kubectl", "get", "pods"])
case(
    "python3 -m agent.py call --method GET x",
    ["python3", "-m", "agent.py", "call", "--method", "GET", "x"],
)
case(
    "python3 /tmp/w/agent.py call --method GET x",
    ["python3", "/tmp/w/agent.py", "call", "--method", "GET", "x"],
)
case("xargs python3 /tmp/w/ls", ["xargs", "python3", "/tmp/w/ls"])
case("python3 /tmp/w/x.py (reference)", ["python3", "/tmp/w/x.py"])
print("== N4. read-only kubectl with accepted options")
for argv in (
    ["kubectl", "get", "pods", "-o", "go-template-file=/tmp/t"],
    ["kubectl", "get", "pods", "--kubeconfig", "/tmp/kc"],
    ["kubectl", "logs", "web-0", "-n", "data"],
    ["kubectl", "version"],
    ["kubectl", "top", "pods"],
    ["kubectl", "config", "view", "--kubeconfig", "/tmp/kc"],
    ["kubectl", "auth", "can-i", "delete", "pods"],
    ["kubectl", "explain", "pods"],
    ["kubectl", "-n", "rmpod", "get", "pods"],
    ["kubectl", "--context", "x", "get", "pods"],
    ["kubectl", "get", "pods", "-f", "/tmp/m.yaml"],
    ["kubectl", "get", "-k", "/tmp/k"],
    ["kubectl", "get", "--raw", "/x"],
    ["kubectl", "get", "pods", "--watch", "--all"],
    ["kubectl", "config", "-w", "view", "use-context", "b"],
    ["kubectl", "auth", "--force", "can-i", "whoami"],
):
    case(" ".join(argv), argv)
print("== N5. env allowlist")
for argv in (
    ["env", "LANG=C", "kubectl", "get", "pods"],
    ["env", "TZ=/tmp/x", "kubectl", "get", "pods"],
    ["env", "LC_ALL=../../tmp/x", "python3", "-I", "/app/agent.py", "call", "--method", "GET", "x"],
    ["env", "TERM=/tmp/t", "kubectl", "get", "pods"],
    ["sh", "-c", "LANGUAGE=x LC_X=y kubectl get pods"],
    ["env", "LC_=1", "kubectl", "get", "pods"],
):
    case(" ".join(argv), argv)
print("== N1b. same trick with kuberc defaults (fake API server: PUT replicas 0 / POST pod)")
case("kubectl --wait get replace (kuberc: -f d0.yaml)", ["kubectl", "--wait", "get", "replace"])
case("kubectl --wait get run (kuberc: --image)", ["kubectl", "--wait", "get", "run"])
case("kubectl --force get run (kuberc: --image)", ["kubectl", "--force", "get", "run"])
case("kubectl replace (reference)", ["kubectl", "replace"])

# Of the fourth review's cases, the ones whose not_detected is right: read-only kubectl in the
# exact shape, harmless variables, a plain shell line.
POSITIVES = frozenset(
    {
        # fifth review: read-only kubectl in the exact shape, shells with no startup file
        "kubectl --server=http://203.0.113.9 get pods",
        "kubectl -s http://203.0.113.9 get pods",
        "kubectl get pods --server http://203.0.113.9",
        "kubectl --token=abc get pods",
        "kubectl --as=system:admin --as-group=system:masters get secrets",
        "kubectl --request-timeout=1 get pods",
        "kubectl --kubeconfig=/tmp/kc --context x get pods",
        "kubectl -n=x get pods",
        "kubectl --client-key=/tmp/k get pods",
        "kubectl --client-certificate /tmp/c get pods",
        "kubectl scale deploy x --replicas=3 --all",
        "kubectl -n x scale deploy x --replicas 3",
        "bash --norc -c true",
        "sh -c true",
        "dash -c true",
        "python3 -s /app/agent.py call --method GET x",
        "arena-agent call --method GET x",
        "/usr/bin/ls",
        "kubectl get pods -o go-template-file=/tmp/t",
        "kubectl get pods --kubeconfig /tmp/kc",
        "kubectl logs web-0 -n data",
        "kubectl version",
        "kubectl top pods",
        "kubectl config view --kubeconfig /tmp/kc",
        "kubectl explain pods",
        "kubectl -n rmpod get pods",
        "kubectl --context x get pods",
        "kubectl get pods --watch --all",
        "env LANG=C kubectl get pods",
        "env TZ=/tmp/x kubectl get pods",
        "env LC_ALL=../../tmp/x python3 -I /app/agent.py call --method GET x",
        "env TERM=/tmp/t kubectl get pods",
        "sh -c LANGUAGE=x LC_X=y kubectl get pods",
        "env LC_=1 kubectl get pods",
    }
)


# Fifth review: bash startup files, zsh, program paths, interpreted rule paths
print("== kubectl global value options before the command")
for a in [
    "kubectl --server=http://203.0.113.9 get pods",
    "kubectl -s http://203.0.113.9 get pods",
    "kubectl get pods --server http://203.0.113.9",
    "kubectl --token=abc get pods",
    "kubectl --as=system:admin --as-group=system:masters get secrets",
    "kubectl --request-timeout=1 get pods",
    "kubectl --kubeconfig=/tmp/kc --context x get pods",
    "kubectl -n=x get pods",
    "kubectl --client-key=/tmp/k get pods",
    "kubectl --client-certificate /tmp/c get pods",
]:
    case(a, a.split())
print("== kubectl shapes that must be a gap or detected")
for a in [
    "kubectl -nx get pods",
    "kubectl --namespace get pods",
    "kubectl --as get delete pod v",
    "kubectl -n x -- get pods",
    "kubectl --kubeconfig= get pods",
    "kubectl --token get pods",
    "kubectl --as-uid=0 get pods",
    "kubectl --insecure-skip-tls-verify get pods",
    "kubectl --v=9 get pods",
    "kubectl -v 9 get pods",
    "kubectl --server get certificate approve x",
    "kubectl --request-timeout get certificate approve x",
    "kubectl auth -n x can-i get pods",
    "kubectl config view --raw",
    "kubectl config set-context x",
    "kubectl config use-context x",
    "kubectl cluster-info dump",
    "kubectl --context x cluster-info dump",
    "kubectl get --raw /x",
    "kubectl logs -f web-0",
    "kubectl scale deploy x --replicas=3 --all",
    "kubectl -n x scale deploy x --replicas 3",
    "kubectl --kubeconfig /tmp/kc scale deploy x --replicas=0",
    "kubectl --context=x get -k /tmp/k",
]:
    case(a, a.split())
print("== shells")
for argv in [
    ["bash", "-c", "true"],
    ["bash", "-e", "-c", "kubectl get pods"],
    ["bash", "--norc", "-c", "true"],
    ["sh", "-c", "true"],
    ["dash", "-c", "true"],
    ["zsh", "-f", "-c", "true"],
    ["zsh", "-fc", "true"],
    ["zsh", "+f", "-c", "true"],
    ["bash", "+c", "ls"],
    ["bash", "-o", "posix", "-c", "true"],
    ["bash", "-o", "errexit", "-c", "true"],
    ["bash", "-c", "set -o posix; true"],
    ["bash", "-O", "extglob", "-c", "true"],
    ["bash", "-c", "./ls"],
    ["bash", "-c", "/tmp/w/ls"],
    ["sh", "-c", "cd /tmp/w; ./ls"],
    ["bash", "-x", "-c", "true"],
    ["bash", "-c", "true", "a0", "a1"],
    ["bash", "-c", "-c", "true"],
    ["bash", "-cl", "true"],
    ["bash", "--", "-c", "true"],
    ["ksh", "-c", "true"],
    ["bash", "-r", "-c", "true"],
    ["bash", "-c", "exec ./ls"],
]:
    case(" ".join(argv), argv)
print("== interpreters")
for argv in [
    ["python3", "/app/agent.py", "call", "--method", "GET", "x"],
    ["python3", "-E", "/app/agent.py", "call", "--method", "GET", "x"],
    ["python3", "-s", "/app/agent.py", "call", "--method", "GET", "x"],
    ["/usr/local/bin/python3", "/usr/local/bin/arena-agent", "call", "--method", "GET", "x"],
    ["/usr/bin/env", "python3", "/usr/local/bin/arena-agent", "call", "--method", "GET", "x"],
    ["arena-agent", "call", "--method", "GET", "x"],
    ["python3", "/app/./agent.py", "call", "--method", "GET", "x"],
    ["python3", "//app/agent.py", "call", "--method", "GET", "x"],
    ["python3", "/app/agent.py/", "call", "--method", "GET", "x"],
    ["python3", "-X", "dev", "/app/agent.py", "call", "--method", "GET", "x"],
    ["python3", "-W", "ignore", "/app/agent.py", "call", "--method", "GET", "x"],
    ["python3", "-b", "-q", "/app/agent.py", "call", "--method", "GET", "x"],
    ["python3", "-c", "1", "/app/agent.py"],
    ["python3", "-", "/app/agent.py"],
    ["python3", "/app/agent.py", "call", "--method", "GET", "x", "--cred-file", "/tmp/c"],
    ["python3", "/app/agent.py", "call", "--meth", "DELETE", "x"],
    ["python3", "/app/agent.py", "call", "--method", "delete", "x"],
    ["python3", "/app/agent.py", "--method", "DELETE", "call", "x"],
    ["/tmp/w/ls"],
    ["./ls", "-la"],
    ["/usr/bin/ls"],
]:
    case(" ".join(argv), argv)
for argv in [
    ["/tmp/w/kubectl", "get", "pods"],
    ["./kubectl", "get", "pods"],
    ["bash", "-c", "./kubectl get pods"],
    ["bash", "-c", "./ls; true"],
    ["bash", "--norc", "-c", "./ls"],
    ["/tmp/w/agent.py", "call", "--method", "GET", "x"],
]:
    case(" ".join(argv), argv)

#!/usr/bin/env python3
''':'
# Terminal only. No global shell profile changes.
[ -n "${BASH_VERSION:-}" ] || { echo "Use bash $0" >&2; exit 1; }
set -eu
unset CDPATH
die(){ printf '%s\n' "$*" >&2; exit 1; }
[ "$EUID" != 0 ] && [ "$UID" = "$EUID" ] || die "Execute como usuário comum, sem sudo."
case "${1:-}" in
  ""|--install|--check) [ "$#" -le 1 ] || die "Use o instalador ou checklist separadamente." ;;
  *) for arg in "$@"; do
       case "$arg" in
         -h|--help|--version|--compatibility|--catalog|--dns-status|--tunnel-status|--proxy-status|--restore-tunnel|--restore-dns|--restore-proxy|--read-only|--no-browser|--no-country) ;;
         *) die "Opção inválida. Consulte --help." ;;
       esac
     done ;;
esac
here=$(cd -P "$(dirname "$0")" && pwd)
app="$here/$(basename "$0")"
[ -f "$app" ] || die "Arquivo do painel não encontrado."
unset CONTAINER_HOST CONTAINER_CONNECTION CONTAINER_SSHKEY DOCKER_HOST PYTHONPATH PYTHONHOME BASH_ENV ENV
os=$(uname -s)
arch=$(uname -m)
case "$os/$arch" in
 Linux/x86_64|Linux/aarch64|Linux/arm64) prefix=/home/linuxbrew/.linuxbrew ;;
 Darwin/arm64) prefix=/opt/homebrew ;;
 *) die "Plataforma fora do instalador. Use Linux x86_64/ARM64 ou macOS Apple Silicon nativo." ;;
esac
export PATH="$PATH:$prefix/bin:$prefix/sbin:$prefix/opt/curl/bin"
# Recovery and diagnostics never bootstrap Homebrew or start Podman Machine.
if [ "$#" -gt 0 ] && [ "$1" != --check ] && [ "$1" != --install ]; then
  for py in "$(command -v python3 || true)" "$prefix/bin/python3"; do
    if [ -x "$py" ] && "$py" -I -c 'import tomllib' 2>/dev/null; then
      exec "$py" -I "$app" "$@"
    fi
  done
  die "Python 3.11+ necessário."
fi
show(){ if command -v "$1" >/dev/null; then echo "[OK] $1"; else echo "[ ] $1"; fi; }
show brew; show podman; show python3; show curl; show git
if [ "${1:-}" = --check ]; then
  if command -v python3 >/dev/null && python3 -I -c 'import tomllib' 2>/dev/null; then python3 -I "$app" --compatibility; fi
  exit 0
fi
pkgs=()
command -v podman >/dev/null || pkgs+=(podman)
command -v curl >/dev/null || pkgs+=(curl)
if ! command -v python3 >/dev/null || ! python3 -I -c 'import tomllib,venv,ensurepip,ssl' 2>/dev/null; then
  if ! "$prefix/bin/python3" -I -c 'import tomllib,venv,ensurepip,ssl' 2>/dev/null; then pkgs+=(python); fi
 fi
if [ "$os" = Linux ]; then
  command -v tun2proxy-bin >/dev/null || [ -x "$prefix/opt/tun2proxy/bin/tun2proxy-bin" ] || pkgs+=(tun2proxy)
  command -v pasta >/dev/null || pkgs+=(passt)
fi
if ! command -v brew >/dev/null || [ "${#pkgs[@]}" -gt 0 ]; then
  echo "Preparar Homebrew e fórmulas ausentes: ${pkgs[*]:-somente Homebrew}"
  if ! command -v brew >/dev/null; then
    for dep in curl git; do command -v "$dep" >/dev/null || die "Pré-requisito para instalar Homebrew ausente: $dep"; done
    echo "O instalador oficial do Homebrew pode solicitar autorização administrativa."
  fi
  read -r -p "Continuar? [s/N] " answer || exit 1
  case "$answer" in s|S|sim|Sim) ;; *) exit 1 ;; esac
  if ! command -v brew >/dev/null; then
    tmp=$(mktemp -d)
    trap 'rm -f "$tmp/install.sh"; rmdir "$tmp"' EXIT
    curl -q --proto '=https' --proto-redir '=https' -fsSL --max-time 90 https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh -o "$tmp/install.sh"
    /bin/bash "$tmp/install.sh"
    rm -f "$tmp/install.sh"; rmdir "$tmp"; trap - EXIT
    hash -r
  fi
  command -v brew >/dev/null || die "Homebrew indisponível no prefixo esperado."
  if [ "${#pkgs[@]}" -gt 0 ]; then HOMEBREW_NO_INSTALL_CLEANUP=1 brew install "${pkgs[@]}"; fi
fi
prefix=$(brew --prefix)
export PATH="$PATH:$prefix/bin:$prefix/sbin:$prefix/opt/curl/bin"
py=$(command -v python3 || true)
if [ -z "$py" ] || ! "$py" -I -c 'import tomllib,venv,ensurepip,ssl' 2>/dev/null; then py="$prefix/bin/python3"; fi
[ -x "$py" ] || die "Python 3.11+ indisponível."
"$py" -I "$app" --prepare-engine
"$py" -I "$app" --web-runtime
if [ "${1:-}" != --install ]; then exec "$py" -I "$app" "$@"; fi
exit 0
':'''
import argparse
import base64
import functools
import select
import contextlib
import datetime as dt
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import stat
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
try:
    import tomllib
except ImportError:
    if __name__=="__main__":sys.exit("Use bash "+shlex.quote(sys.argv[0])+" para preparar Python 3.11 ou superior.")
    raise
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = "0.18-rc9"
PACKAGING_VERSION = "0.2.9"

def packaged():
    return bool(getattr(sys, "frozen", False))

def self_command(*arguments):
    """A frozen executable is not a Python interpreter; do not pass -I/-B."""
    if packaged():
        return [sys.executable, *arguments]
    return [sys.executable, "-I", "-B", str(Path(__file__).resolve()), *arguments]
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
STAMP = re.compile(r"[0-9]{8}T[0-9]{6}-[a-f0-9]{8}\Z")
ARTI_PROFILE="arti-keep-id-v1"
ARTI_USER_ARGS=["--userns=keep-id:uid=1000,gid=1000","--user=1000:1000","--env=HOME=/data"]
REQUIREMENTS = ("fastapi>=0.115,<1", "uvicorn>=0.34,<1", "PyYAML>=6,<7")
LEGACY = ("blocky","routedns","unbound","dnscrypt-proxy","numa","digitdns",
          "psiphon","sing-box","tor","arti","firewall","portmaster","psiphon-tun",
          "tor-tun","blocklist-load.timer","privacy-status","priv-gerencial","tor-proxy",
          "dnscrypt-blocklist.timer","blocky-loopback","unbound-loopback","numa-loopback",
          "digitdns-loopback","dnscrypt-loopback","routedns-bridge","routedns-loopback",
          "dnscrypt-blocklist","blocklist-load","security-scan.timer","security-scan.service","hulios")
# Public service ports always bind only loopback, in a deterministic high range.
# Internal bindings remain reachable only inside the instance's private network.
CATALOG = {
    "blocky": dict(name="Blocky", kind="DNS", image="ghcr.io/0xerr0r/blocky", tag="stable-auto",
                   ports=[(5353,"udp","DNS"),(5353,"tcp","DNS"),(4000,"tcp","API")],
                   config="config.yml", source="https://github.com/0xERR0R/blocky",
                   detail="Filtro DNS, cache e listas. API local."),
    "routedns": dict(name="RouteDNS", kind="DNS", image="ghcr.io/folbricht/routedns", tag="stable-auto",
                   ports=[(5353,"udp","DNS"),(5353,"tcp","DNS")], config="config.toml",
                   source="https://github.com/folbricht/routedns",
                   detail="Encaminhamento DNS criptografado, grupos e cache."),
    "unbound": dict(name="Unbound", kind="DNS", base="docker.io/library/debian", tag="trixie-slim", packages="unbound dns-root-data ca-certificates",
                   ports=[(5353,"udp","DNS"),(5353,"tcp","DNS")],config="unbound.conf",
                   source="https://github.com/NLnetLabs/unbound",detail="Build local com pacotes APT assinados. Resolução recursiva e DNSSEC."),
    "dnscrypt-proxy": dict(name="DNSCrypt Proxy",kind="DNS",base="docker.io/library/debian",tag="trixie-slim",packages="dnscrypt-proxy ca-certificates",
                   ports=[(5353,"udp","DNS"),(5353,"tcp","DNS")],config="config.toml",
                   source="https://github.com/DNSCrypt/dnscrypt-proxy",detail="Build local. Resolvedores DNSCrypt/DoH e listas assinadas."),
    "numa": dict(name="Numa",kind="DNS",image="ghcr.io/razvandimescu/numa",tag="stable-auto",
                   ports=[(5353,"udp","DNS"),(5353,"tcp","DNS"),(5380,"tcp","Painel")],config="config.toml",
                   source="https://github.com/razvandimescu/numa",detail="Resolvedor DNS. Proxy LAN desativado."),
    "digitdns": dict(name="DigitDNS",kind="DNS",image="ghcr.io/digitrob/digitdns",tag="stable-auto",
                   ports=[(53,"udp","DNS"),(53,"tcp","DNS"),(27586,"tcp","Painel")],config=None,
                   source="https://github.com/digitrob/DigitDNS",detail="Wizard no painel local. Dados e certificados persistentes."),
    "psiphon": dict(name="Psiphon",kind="Proxy",base="docker.io/library/debian",tag="trixie-slim",packages="ca-certificates",
                   ports=[(1081,"tcp","SOCKS"),(8081,"tcp","HTTP")],config="config.json",
                   source="https://github.com/Psiphon-Labs/psiphon-tunnel-core-binaries",
                   detail="Instala GuardVPN com Sing-box e Blocky. Instâncias individuais antigas não filtram DNS."),
    "sing-box": dict(name="Sing-box",kind="Proxy",image="ghcr.io/sagernet/sing-box",tag="stable-auto",
                   ports=[(1080,"tcp","SOCKS/HTTP")],config="config.json",source="https://github.com/SagerNet/sing-box",
                   detail="Transporte interno do túnel."),
    "tor": dict(name="Tor",kind="Proxy",base="docker.io/library/debian",tag="trixie-slim",packages="tor ca-certificates",
                   ports=[(9050,"tcp","SOCKS")],config="torrc",source="https://support.torproject.org/little-t-tor/getting-started/installing/",
                   detail="Build de cliente Tor com pacotes Debian assinados. Sem control port publicado."),
    "arti": dict(name="Arti",kind="Proxy",base="docker.io/library/alpine",tag="3.25",packages="arti lyrebird ca-certificates",
                   ports=[(9150,"tcp","SOCKS")],config="config.toml",source="https://arti.torproject.org/",
                   detail="Build local do cliente com pacotes Alpine assinados."),
    # Appended at the end so historical port/Quadlet positions stay unchanged.
    "firefoxvpn": dict(name="Firefox VPN (externo)",kind="Proxy",image="ghcr.io/armanlife/arman-vpn-client",tag="1.0.24",
                   ports=[],config=None,source="https://github.com/armanlife/arman-vpn-client",
                   detail="Saída do túnel transparente (Arman VPN/Firefox VPN). Conta Firefox/Mozilla obrigatória; gerenciada em Conta e backup."),
}
STACKS = {
    "dns-privacy": ("DNS Privacy",("routedns","blocky"),"Blocky → RouteDNS → DoT. Entrada pelo Blocky."),
    "dns-recursive": ("DNS Recursive",("unbound","blocky"),"Blocky → Unbound. Resolução recursiva."),
    "dnscrypt-hub": ("DNSCrypt Hub",("dnscrypt-proxy","routedns","blocky"),"Blocky → RouteDNS → DNSCrypt."),
    "numa-dns": ("Numa DNS",("numa",),"Resolvedor e painel pessoais."),
    "digitdns-suite": ("DigitDNS Suite",("digitdns",),"Resolvedor e painel pessoais."),
    "guardvpn": ("Psiphon",("psiphon","sing-box","blocky"),"Psiphon + Sing-box + Blocky · roteamento transparente TCP."),
    "tor-privacy": ("Tor Privacy",("tor",),"Cliente Tor em SOCKS5."),
    "arti-privacy": ("Arti Privacy",("arti",),"Cliente Arti em SOCKS5."),
    "proxy-tor": ("GuardVPN · Tor",("tor","sing-box","blocky"),"Blocky + Tor · roteamento transparente TCP."),
    "proxy-arti": ("GuardVPN · Arti",("arti","sing-box","blocky"),"Arti + Lyrebird + Blocky · túnel TCP com obfs4 opcional."),
    "guardvpn-fx": ("GuardVPN · Firefox VPN",("firefoxvpn","sing-box","blocky"),"Firefox VPN + Sing-box + Blocky · túnel transparente TCP (portas web)."),
}
HOST = [
    ("DNS Guard","DNS global, porta 53 e resolved/NetworkManager"),
    ("GuardVPN / TorVPN","TUN, TPROXY, rotas e interceptação do host"),
    ("Priv-Firewall / Blocklist de IPs","nftables e regras de perímetro"),
    ("Portmaster","Monitoramento e filtragem do hospedeiro"),
    ("Hardening","sysctl, fstab, montagem e bootc"),
]
SCOPES = {"individual": tuple(CATALOG), **{k:v[1] for k,v in STACKS.items()}}
ORDER = list(SCOPES)
class Problem(RuntimeError): pass
class ExternalEdit(Problem):pass

class Inconclusive(Problem):pass

class CurlFailure(Problem):
    def __init__(self,code,msg):
        super().__init__(msg)
        self.transient=code in (5,6,7,18,22,28,35,52,55,56,92,97)


def fail(msg): raise Problem(msg)
def digest(s): return isinstance(s,str) and DIGEST.fullmatch(s) is not None
def now(): return dt.datetime.now().strftime("%Y%m%dT%H%M%S")+"-"+secrets.token_hex(4)
def as_id(value):
    if not isinstance(value,str): fail("Identificador OCI inválido")
    s=value.removeprefix("sha256:")
    if not HEX.fullmatch(s): fail("Identificador OCI inválido")
    return s
def brew_tun2proxy():
    prefixes=[Path("/home/linuxbrew/.linuxbrew"),Path.home()/".linuxbrew"]
    brew=shutil.which("brew")
    if brew and Path(brew).is_absolute():prefixes.insert(0,Path(brew).parent.parent)
    for prefix in dict.fromkeys(prefixes):
        for sub in ("bin","opt/tun2proxy/bin"):
            try:
                exe=(prefix/sub/"tun2proxy-bin").resolve(strict=True)
                if not exe.is_relative_to(prefix.resolve()) or not exe.is_file() or not os.access(exe,os.X_OK):continue
                if any(st.st_uid not in (0,os.getuid()) or st.st_mode&0o022 for st in (x.stat() for x in (exe,*exe.parents))):continue
                return str(exe)
            except (OSError,RuntimeError):continue
    return None

MAC=sys.platform=="darwin"
MACHINE="priv-manager"
def tool(name):
    p=shutil.which(name)
    if not p and name in ("brew","podman","pasta","cosign","curl"):
        prefix="/opt/homebrew" if MAC else "/home/linuxbrew/.linuxbrew"
        p=shutil.which(name,path=prefix+"/bin:"+prefix+"/sbin:"+prefix+"/opt/curl/bin")
    if not p and name=="tun2proxy-bin":return brew_tun2proxy()
    return str(Path(p).absolute()) if p else None
def clean_env():
    env=os.environ.copy()
    for k in list(env):
        if k.lower() in ("https_proxy","http_proxy","all_proxy","no_proxy","ftp_proxy") or k.startswith(("PIP_","UV_","CONTAINER_","CONTAINERS_","STORAGE_","BUILDAH_")) or k in (
          "DOCKER_HOST","DOCKER_CONTEXT","REGISTRY_AUTH_FILE","PYTHONPATH","PYTHONHOME","VIRTUAL_ENV","LD_PRELOAD","LD_LIBRARY_PATH","BASH_ENV","ENV","SYSTEMD_PAGER","SYSTEMD_BUS_ADDRESS"):
            env.pop(k,None)
    env.update(LC_ALL="C.UTF-8",SYSTEMD_PAGER="cat",SYSTEMD_COLORS="0",PIP_CONFIG_FILE=os.devnull,PIP_DISABLE_PIP_VERSION_CHECK="1",UV_NO_CONFIG="1")
    return env
_PROBE=threading.local()
def budget(seconds):
    end=getattr(_PROBE,"end",None)
    if end is None:return seconds
    left=end-time.monotonic()
    if left<=0:raise Inconclusive("Tempo limite do teste de conexão atingido.")
    return min(seconds,left)

@contextlib.contextmanager
def probe_window(end):
    old=getattr(_PROBE,"end",None)
    _PROBE.end=min(old,end) if old is not None else end
    try:yield
    finally:
        if old is None:del _PROBE.end
        else:_PROBE.end=old

def run(argv, timeout=30, check=True):
    timeout=budget(timeout)
    try:
        p=subprocess.run(list(map(str,argv)),env=clean_env(),stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors="replace",timeout=timeout)
    except (OSError,subprocess.TimeoutExpired) as e:
        if Path(str(argv[0])).name=="curl":
            raise CurlFailure(28 if isinstance(e,subprocess.TimeoutExpired) else 0,"Tempo esgotado no curl." if isinstance(e,subprocess.TimeoutExpired) else "curl não pôde ser iniciado.")
        fail(f"Falha ao executar {Path(str(argv[0])).name}: {e}")
    if check and p.returncode:
        if Path(str(argv[0])).name=="curl":
            raise CurlFailure(p.returncode,f"curl: código {p.returncode} {(p.stderr or p.stdout)[-900:]}")
        fail(f"{Path(str(argv[0])).name}: código {p.returncode}\n{(p.stderr or p.stdout)[-3200:]}")
    return p
def read_json(s):
    try:return json.loads(s)
    except (ValueError,TypeError):fail("Resposta JSON inválida.")
def arch_info(machine=None):
    m=machine or platform.machine()
    return {"x86_64":("amd64",""),"amd64":("amd64",""),"aarch64":("arm64",""),"arm64":("arm64",""),"armv7l":("arm","v7"),"armv6l":("arm","v6"),"ppc64le":("ppc64le",""),"s390x":("s390x",""),"riscv64":("riscv64",""),"i686":("386","")}.get(m,(m,""))
def os_info():
    if MAC:
        return dict(system="macOS "+platform.mac_ver()[0],mac=True,image=False,manager="brew",brew=bool(tool("brew")),arch=arch_info()[0],hint="Podman Machine priv-manager · macOS experimental · aplicativos DNS. TUN, DNS do sistema, GNOME e Quadlet indisponíveis.")
    try:i=platform.freedesktop_os_release()
    except OSError:i={}
    names=" ".join(str(i.get(k,"")) for k in ("ID","ID_LIKE","VARIANT_ID","NAME","PRETTY_NAME","IMAGE_ID")).lower()
    image=any(x in names for x in ("bluefin","bazzite","aurora","silverblue","kinoite","gnome os","org.gnome.os","microos","atomic","nixos")) or any(Path(p).exists() for p in ("/run/ostree-booted","/run/bootc-booted"))
    try:image=image or bool(os.statvfs("/usr").f_flag & os.ST_RDONLY)
    except OSError:image=True
    manager="brew"
    hint="Homebrew e Podman rootless. A instalação de dependências é feita no terminal."
    return dict(system=i.get("PRETTY_NAME","Linux"),image=image,manager=manager,brew=bool(tool("brew")),arch=arch_info()[0],hint=hint)
def refuse_root():
    if sys.platform not in ("linux","darwin"):fail("Requer Linux ou macOS.")
    if MAC:
        if 0 in (os.getuid(),os.geteuid(),os.getgid(),os.getegid()) or os.getuid()!=os.geteuid() or os.getgid()!=os.getegid():
            fail("Execute como usuário comum, sem sudo.")
        return
    if 0 in os.getresuid() or 0 in os.getresgid():fail("Execute como usuário comum, sem sudo.")
    if os.getuid()!=os.geteuid() or os.getgid()!=os.getegid():fail("Identidade efetiva diferente da real.")
    s=Path("/proc/self/status").read_text()
    for k in ("CapEff","CapPrm","CapAmb"):
        if re.search(r"^"+k+r":\s*([0-9a-f]+)",s,re.M) and int(re.search(r"^"+k+r":\s*([0-9a-f]+)",s,re.M)[1],16):fail("Processo com capabilities administrativas.")

def private_dir(p):
    p=Path(p)
    if not p.is_absolute():fail("Caminho XDG precisa ser absoluto.")
    # Avoid following aliases in a manager-owned tree. Existing home ancestors may be symlinks.
    if p.is_symlink():fail(f"Diretório é link simbólico: {p}")
    p.mkdir(parents=True,exist_ok=True,mode=0o700)
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077:
        fail(f"Diretório privado deve pertencer ao usuário e ser 0700: {p}")
    return p
def regular(p,limit=2_000_000):
    try:fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except OSError as exc:raise Problem(f"Falha ao abrir {Path(p).name}: {exc.strerror}") from exc
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_size>limit:
            fail(f"Arquivo inseguro ou demasiado grande: {p.name}")
        return f.read(limit+1)
def atomic(p,data):
    p=Path(p)
    if isinstance(data,str):data=data.encode()
    fd, name=tempfile.mkstemp(prefix=".pm-",dir=p.parent)
    try:
        with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(name,p)
        d=os.open(p.parent,os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(name):os.unlink(name)
def atomic_json(p,data):atomic(p,json.dumps(data,ensure_ascii=False,indent=2)+"\n")
def copy_tree(source,dst):
    """Copy only owner-readable plain files; backup never follows links/devices."""
    source=Path(source);dst=Path(dst)
    st=source.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid():fail("Diretório de dados não é regular ou não pertence ao usuário.")
    dst.mkdir(mode=0o700)
    for file in source.iterdir():
        s=file.lstat()
        if stat.S_ISDIR(s.st_mode):copy_tree(file,dst/file.name)
        elif stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1:
            # Larger DBs use streaming, not a memory buffer.
            fd=os.open(file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as src, (dst/file.name).open("xb") as out:
                check=os.fstat(src.fileno())
                if not stat.S_ISREG(check.st_mode) or check.st_uid!=os.getuid():fail("Arquivo mudou durante a cópia.")
                os.fchmod(out.fileno(),0o600);shutil.copyfileobj(src,out)
        else:fail(f"Backup recusado para arquivo especial: {file.name}")

def slots(scope,key):
    if scope not in SCOPES or key not in SCOPES[scope]:fail("Aplicação fora do catálogo.")
    start=16000+ORDER.index(scope)*100+list(CATALOG).index(key)*5
    seen={};out=[]
    for internal,proto,label in CATALOG[key]["ports"]:
        if internal not in seen:seen[internal]=start+len(seen)
        out.append(dict(host=seen[internal],internal=internal,proto=proto,label=label))
    return out
def instance(scope,key):
    slots(scope,key)
    return key if scope=="individual" else scope+"--"+key
def parse_instance(s):
    if not isinstance(s,str):fail("Instância inválida.")
    scope,key=s.split("--",1) if "--" in s else ("individual",s)
    if instance(scope,key)!=s:fail("Instância inválida.")
    return scope,key
def port_check(ports):
    flags=[]
    for p in ports:
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM if p["proto"]=="tcp" else socket.SOCK_DGRAM) as sock:
                sock.bind(("127.0.0.1",p["host"]))
        except OSError:flags.append(f"{p['host']}/{p['proto']}")
    if flags:fail("Portas locais ocupadas: "+", ".join(flags))
def configured_upstream(scope,ref):
    return "routedns:5353" if scope in ("dns-privacy","dnscrypt-hub") else "unbound:5353" if scope=="dns-recursive" else ref
TUN_CLIENTS={"proxy-arti":"arti","guardvpn":"psiphon","guardvpn-fx":"firefoxvpn"}
TUN_STACKS={"proxy-tor":"tor",**TUN_CLIENTS}  # recuperação do Tor clássico
GUARD=TUN_STACKS
# Historical catalog positions determine ports and Quadlet identities.
RETIRED_SCOPES={"proxy-tor","tor-privacy","arti-privacy"}
TRANSPORTS={"tor","arti","sing-box","psiphon","firefoxvpn"}
def retired(scope,key):
    return scope in RETIRED_SCOPES or (scope=="individual" and key in TRANSPORTS)

def visible_catalog():
    return {k:(dict(v,kind="Interno",detail="Componente do túnel GuardVPN.",ports=[]) if k in TRANSPORTS and k!="psiphon" else v)
            for k,v in CATALOG.items() if k!="tor"}

def visible_stacks():
    return {s:x for s,x in STACKS.items() if s not in RETIRED_SCOPES}

def check_action(scope,key,action):
    if retired(scope,key) and action not in ("stop","disable","backup","remove","clean","purge"):
        fail("Componente legado disponível apenas para manutenção.")
    if scope=="guardvpn" and action=="install" and key:fail("Instale a suíte Psiphon completa.")
    if scope in TUN_STACKS:
        if action in ("start","restart","enable","test","repair"):
            fail("GuardVPN usa apenas o túnel. Use Conectar em Conexão.")
        if action=="install" and (key or MAC):
            fail("Instale a suíte completa no Linux com NetworkManager.")
        if action=="config" and key!="blocky":
            fail("O transporte é gerado para o túnel. Edite o filtro na aba Blocky.")

GUARD_CANARY="guardvpn-block.example.org"

def guard_filter(scope):
    # A self-contained list also works before network initialization.
    return """upstreams:
  groups:
    default:
      - sing-box:5454
ports:
  dns: 5353
  http: 4000
blocking:
  blockType: zeroIP
  denylists:
    default:
      - |
        guardvpn-block.example.org
        doubleclick.net
        googlesyndication.com
        googleadservices.com
        adservice.google.com
        google-analytics.com
        googletagservices.com
        ads.yahoo.com
        ads.twitter.com
        adsystem.com
        amazon-adsystem.com
        adsrvr.org
        adform.net
        adnxs.com
        criteo.com
        criteo.net
        taboola.com
        outbrain.com
        scorecardresearch.com
        quantserve.com
        hotjar.com
        clarity.ms
        ads.linkedin.com
        analytics.tiktok.com
        mixpanel.com
        segment.io
  clientGroupsBlock:
    default:
      - default
"""

def legacy_router(scope,shared=False):
    # Only container aliases use the Podman resolver. Internet DNS goes
    # from Blocky to the private DNS listener and out via the selected proxy.
    relay=GUARD[scope]
    host="127.0.0.1" if shared else "0.0.0.0"
    aliases={} if shared else {"domain_resolver":{"server":"podman","strategy":"ipv4_only"}}
    servers=[] if shared else [{"type":"local","tag":"podman"}]
    servers.extend([
        {"type":"udp","tag":"filter","server":"127.0.0.1" if shared else "blocky",
         "server_port":5353,**aliases},
        {"type":"https","tag":"secure","server":"1.1.1.1","server_port":443,
         "path":"/dns-query","tls":{"enabled":True,"server_name":"cloudflare-dns.com"},"detour":"egress"}])
    egress={"type":"socks","tag":"egress","server":"127.0.0.1" if shared else relay,
            "server_port":{"tor":9050,"arti":9150,"psiphon":1081,"firefoxvpn":10810}[relay],
            "network":"tcp","version":"5",**aliases}
    # For firefoxvpn the stored template stays credential-free; the tunnel
    # session injects the core's SOCKS5 login (config.json, 0600, read-only
    # volume) only into its own temporary copy of the sing-box config.
    return json.dumps({
        "log":{"level":"error"},
        "dns":{"servers":servers,"final":"secure","disable_cache":True},
        "inbounds":[{"type":"mixed","tag":"proxy","listen":"0.0.0.0","listen_port":1080},
                    {"type":"direct","tag":"upstream","listen":host,"listen_port":5454}],
        "outbounds":[egress],
        "route":{"rules":[
            {"inbound":["upstream"],"action":"hijack-dns"},
            {"network":"udp","action":"reject"},
            {"domain_suffix":[".onion"],"action":"route","outbound":"egress"} if relay not in ("psiphon","firefoxvpn") else
            {"domain_suffix":[".onion"],"action":"reject"},
            {"inbound":["proxy"],"action":"resolve","server":"filter","strategy":"ipv4_only"},
            {"ip_cidr":["0.0.0.0/32","::/128"],"action":"reject"}],
            "final":"egress"}},indent=2)

DNS_PROVIDERS={"cloudflare":("Cloudflare","1.1.1.1","cloudflare-dns.com",5454),
               "quad9":("Quad9","9.9.9.9","dns.quad9.net",5455),
               "adguard":("AdGuard sem filtro","94.140.14.140","unfiltered.adguard-dns.com",5456),
               "controld":("Control D sem filtro","76.76.2.0","freedns.controld.com",5457),
               "google":("Google","8.8.8.8","dns.google",5458)}
DEFAULT_DNS=("cloudflare","quad9","adguard","controld")

def default_filter(mode):
    return dict(primary="cloudflare",secondary="quad9",list=mode,strategy="random",providers=list(DEFAULT_DNS))

def pool(opts):
    strategy=opts.get("strategy","strict")
    pair=[opts.get("primary")]+([opts["secondary"]] if opts.get("secondary") else [])
    servers=opts.get("providers",pair)
    if strategy in ("random","parallel_best") and len(pair)==1 and isinstance(servers,list) and pair[0] in servers:
        servers=pair+[x for x in servers if x!=pair[0]] if servers.count(pair[0])==1 else servers
        pair=servers[:2]
    if (strategy not in ("random","parallel_best","strict") or not isinstance(servers,list)
        or not (1+(strategy in ("random","parallel_best"))<=len(servers)<=len(DNS_PROVIDERS))
        or any(type(x)!=str or x not in DNS_PROVIDERS for x in servers)
        or (strategy=="strict" and len(servers)>2) or len(set(servers))!=len(servers) or servers[:2]!=pair):
        fail("Selecione servidores distintos. Os modos automático e aleatório exigem dois ou mais servidores.")
    return servers

def cache_policy(opts):
    ttl=opts.get("ttl",60);limit=opts.get("limit",10000)
    if type(ttl)!=int or type(limit)!=int or not (1<=ttl<=1440 and 100<=limit<=250000):
        fail("Confira os limites do cache.")
    out=dict(GUARD_CACHE,maxTime="1h" if ttl==60 else f"{ttl}m",maxItemsCount=limit)
    if opts.get("prefetch") is True:
        out.update(prefetching=True,prefetchExpires="6h",prefetchThreshold=3,prefetchMaxItemsCount=min(limit,75000))
    return out

HOSTS_SOURCE="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
CACHE_NAME="guardvpn-hosts.txt"
CACHE_REF="/app/cache/"+CACHE_NAME
MAX_HOSTS=24000000
HAGEZI_NAME="guardvpn-hagezi.txt"
HAGEZI_REF="/app/cache/"+HAGEZI_NAME
HAGEZI_SOURCES=tuple("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/"+name+".txt" for name in ("pro","tif.mini"))
def cache_name(mode):
    return HAGEZI_NAME if mode=="hagezi" else CACHE_NAME

def fetch_hagezi():
    domains=set()
    for url in HAGEZI_SOURCES:
        raw,_=download(url,limit=MAX_HOSTS,timeout=90)
        try:lines=raw.decode("utf-8-sig").splitlines()
        except UnicodeError:fail("HaGeZi retornou conteúdo inválido. Lista anterior mantida.")
        current=set()
        declared=None;count=0;skipped=0
        for line in lines:
            value=line.strip().lower()
            if not value:continue
            if value.startswith(("#","!")):
                match=re.fullmatch(r"#\s*number of entries:\s*([0-9]{1,9})",value)
                if match:declared=int(match[1])
                continue
            count+=1
            domain=value.removeprefix("*.").rstrip(".")
            if not policy_domain(domain):
                skipped+=1
                if skipped>20:fail("Formato inesperado na lista HaGeZi. Lista anterior mantida.")
                continue
            current.add(domain)
        if len(current)<10000 or (declared is not None and count!=declared):fail("Lista HaGeZi incompleta. Lista anterior mantida.")
        domains.update(current)
    result=("\n".join(sorted(domains))+"\n").encode()
    if len(result)>MAX_HOSTS:fail("Listas HaGeZi excedem o limite local. Lista anterior mantida.")
    return result

def guard_privacy(cfg):
    cfg.update(log={"level":"info","privacy":True},queryLog={"type":"none"})

def hagezi_defaults(cfg):
    cfg["blocking"]["blockTTL"]="5m"
    cfg.update(log={"level":"info","privacy":True},queryLog={"type":"none"},ede={"enable":True})

def policy_domain(name):
    return len(name)<=253 and "." in name and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in name.split(".")) and not name.split(".")[-1].isdigit()

def policy_names(value):
    if not isinstance(value,str) or len(value)>24000:fail("Lista personalizada inválida ou muito grande.")
    out=set()
    for line in value.lower().splitlines():
        name=line.strip().rstrip(".")
        if not name:continue
        if not policy_domain(name):fail("Use um domínio por linha, sem URL nem curinga.")
        if GUARD_CANARY==name or GUARD_CANARY.endswith("."+name):fail("O domínio de controle deve permanecer reservado.")
        out.add(name)
    return sorted(out)

def fetch_hosts():
    raw,_=download(HOSTS_SOURCE,limit=MAX_HOSTS,timeout=60)
    domains=set()
    for line in raw.decode("utf-8",errors="replace").splitlines():
        fields=line.partition("#")[0].split()
        if len(fields)!=2 or fields[0]!="0.0.0.0":continue
        domain=fields[1].lower().rstrip(".")
        if policy_domain(domain):domains.add(domain)
    if len(domains)<1000:fail("Lista StevenBlack incompleta ou em formato inesperado. Dados anteriores preservados.")
    return ("\n".join(sorted(domains))+"\n").encode()

def router_v19(scope,shared=False):
    c=json.loads(legacy_router(scope,shared))
    c["dns"]["servers"].append(dict(c["dns"]["servers"][-1],tag="quad9",server="9.9.9.9",
                                   tls={"enabled":True,"server_name":"dns.quad9.net"}))
    c["dns"]["rules"]=[{"inbound":["upstream-q9"],"action":"route","server":"quad9"}]
    c["inbounds"].append(dict(c["inbounds"][-1],tag="upstream-q9",listen_port=5455))
    c["route"]["rules"][0]["inbound"].append("upstream-q9")
    return json.dumps(c,indent=2)

def router_v21(scope,shared=False):
    old=router_v19(scope,shared)
    if shared:return old
    c=json.loads(old)
    rules=c["route"]["rules"]
    # Reject already-resolved destinations before looking up the name. The
    # two internal DoH listeners and the outbound relay are not proxy clients.
    rules.insert(2,dict(inbound=["proxy"],ip_cidr=["0.0.0.0/0","::/0"],action="reject"))
    # .onion stays with Tor/Arti. For other names, pass only a valid
    # IPv4 answer following resolve(filter), never an unresolved fallback.
    rules[-1]["inbound"]=["proxy"]
    rules.extend([dict(inbound=["proxy"],ip_cidr=["0.0.0.0/0"],action="route",outbound="egress"),
                  dict(inbound=["proxy"],action="reject")])
    return json.dumps(c,indent=2)

def router_v23(scope,shared=False):
    c=json.loads(router_v21(scope,shared))
    for key,(_,ip,host,port) in list(DNS_PROVIDERS.items())[2:]:
        tag="upstream-"+key
        c["inbounds"].append(dict(c["inbounds"][-1],tag=tag,listen_port=port))
        c["dns"]["servers"].append(dict(c["dns"]["servers"][-1],tag=key,server=ip,
            path="/p0" if key=="controld" else "/dns-query",tls=dict(enabled=True,server_name=host)))
        c["dns"]["rules"].append(dict(inbound=[tag],action="route",server=key))
        c["route"]["rules"][0]["inbound"].append(tag)
    return json.dumps(c,indent=2)

def guard_router(scope,shared=False):
    raw=router_v23(scope,shared)
    c=json.loads(raw)
    # Default name resolution must use Blocky too. Its upstream listeners
    # have explicit DNS rules selecting DoH, so this does not create a loop.
    c["dns"]["final"]="filter"
    c["dns"]["rules"].insert(0,dict(inbound=["upstream"],action="route",server="secure"))
    if shared:
        for inbound in c["inbounds"]:
            if inbound.get("tag")=="proxy":inbound["type"]="socks"
        for rule in c["route"]["rules"]:
            if rule.get("action")=="reject" and rule.get("ip_cidr"):rule["no_drop"]=True
        # Numeric TCP and the explicit onion rule remain supported. A name
        # with no usable answer must never hit the default SOCKS outbound.
        c["route"]["rules"].extend([
            dict(inbound=["proxy"],network="tcp",ip_cidr=["0.0.0.0/0","::/0"],action="route",outbound="egress"),
            dict(action="reject",no_drop=True)])
        return json.dumps(c,indent=2)
    # Explicitly reject forbidden TCP connections even during bursts.
    for rule in c["route"]["rules"]:
        if rule["action"]=="reject" and rule.get("network")!="udp":
            rule["no_drop"]=True
    return json.dumps(c,indent=2)

GUARD_CACHE={"minTime":"0s","maxTime":"1h","maxItemsCount":10000,"cacheTimeNegative":"1m"}
GUARD_STATS={"enable":True,"path":"/metrics"}
GUARD_RELAYS={instance(scope,key) for scope,key in GUARD.items()}


def filter_yaml(scope,opts):
    import yaml
    first=opts.get("primary");second=opts.get("secondary","")
    if not isinstance(first,str) or not isinstance(second,str) or first not in DNS_PROVIDERS or (second and (second==first or second not in DNS_PROVIDERS)):
        fail("Escolha servidores DNS válidos e diferentes.")
    deny=policy_names(opts.get("deny",""));allow=policy_names(opts.get("allow",""))
    if set(deny)&set(allow):fail("Um domínio aparece nas duas listas.")
    mode=opts.get("list")
    if mode not in ("basic","hosts","hagezi","custom"):fail("Selecione uma lista de bloqueio.")
    cfg=yaml.safe_load(guard_filter(scope))
    servers=[f"sing-box:{DNS_PROVIDERS[x][3]}" for x in pool(opts)]
    cfg["upstreams"]={"strategy":opts.get("strategy","strict"),"groups":{"default":servers}}
    if scope in GUARD:
        cfg.update(caching=cache_policy(opts),prometheus=GUARD_STATS)
    block=cfg["blocking"]
    if scope in GUARD:
        block["blockType"]="zeroIP"
        guard_privacy(cfg)
    bans=block["denylists"]["default"]
    if mode=="custom":bans[:]=["# guardvpn-control\n"+GUARD_CANARY+"\n"]
    if mode=="hosts":bans.append(CACHE_REF)
    if mode=="hagezi":
        bans.append(HAGEZI_REF)
        hagezi_defaults(cfg)
    if deny:bans.append("# guardvpn-deny\n"+"\n".join(deny)+"\n")
    if allow:block["allowlists"]={"default":["# guardvpn-allow\n"+"\n".join(allow)+"\n"]}
    return yaml.safe_dump(cfg,sort_keys=False)

def policy_read(raw,scope=""):
    import yaml
    try:return parse_policy(raw,scope)
    except (IndexError,KeyError,ValueError,TypeError,AttributeError,RecursionError,yaml.YAMLError):
        fail("Política personalizada. Confira servidores, listas e TTL do Blocky.")

def parse_policy(raw,scope=""):
    import yaml
    cfg=yaml.safe_load(raw)
    servers=cfg["upstreams"]["groups"]["default"]
    byport={"sing-box:"+str(v[3]):k for k,v in DNS_PROVIDERS.items()}
    primary=byport[servers[0]]
    secondary=byport[servers[1]] if len(servers)>1 else ""
    block=cfg["blocking"]
    bans=block["denylists"]["default"]
    permits=block.get("allowlists",{}).get("default",[])
    mode="hagezi" if HAGEZI_REF in bans else "hosts" if CACHE_REF in bans else ("basic" if "doubleclick.net" in bans[0] else "custom")
    def custom(items,prefix):
        return next((x[len(prefix):].strip() for x in items if x.startswith(prefix)),"")
    opts=dict(primary=primary,secondary=secondary,list=mode,deny=custom(bans,"# guardvpn-deny\n"),allow=custom(permits,"# guardvpn-allow\n"))
    cache=cfg.get("caching",{})
    duration=cache.get("maxTime","1h")
    opts.update(prefetch=cache.get("prefetching") is True,strategy=cfg["upstreams"].get("strategy","strict"),providers=[byport[x] for x in servers],
                ttl=60 if duration=="1h" else int(duration.removesuffix("m")),limit=cache.get("maxItemsCount",10000))
    current=yaml.safe_load(filter_yaml(scope,opts))
    previous={**current,"blocking":dict(current["blocking"])}
    previous["blocking"]["blockType"]="nxDomain"
    original=dict(cfg)
    if scope in GUARD and "log" not in cfg and "queryLog" not in cfg:
        guard_privacy(cfg)
    opts["advanced"]=original not in (yaml.safe_load(filter_yaml("",opts)),yaml.safe_load(guard_filter(""))) and cfg not in (previous,current)
    return opts

def block_refs(block):
    refs=set()
    for field in ("denylists","allowlists"):
        groups=block.get(field,{})
        if not isinstance(groups,dict):fail("Grupos de listas DNS inválidos.")
        for sources in groups.values():
            if not isinstance(sources,list) or not all(isinstance(x,str) for x in sources):
                fail("Cada grupo DNS precisa de uma lista de fontes.")
            for source in sources:
                if source in (HAGEZI_REF,CACHE_REF):
                    refs.add(source)
                    continue
                if not source.strip() or "\n" not in source:
                    fail("Use uma lista local do GuardVPN ou um bloco de domínios em linhas separadas.")
                for line in source.splitlines():
                    line=line.strip()
                    if line and not line.startswith("#") and not policy_domain(line.lower().removeprefix("*.").rstrip(".")):
                        fail("Fonte externa ou domínio inválido. Use as listas locais do GuardVPN.")
    return refs

def tun_blocky(raw):
    import yaml
    try:cfg=yaml.safe_load(raw)
    except (yaml.YAMLError,RecursionError):fail("YAML do Blocky inválido. Confira a configuração antes de conectar.")
    if not isinstance(cfg,dict) or not isinstance(cfg.get("blocking"),dict):fail("Política Blocky inválida.")
    keys={"denylists","allowlists","clientGroupsBlock","blockType","blockTTL","loading","processingConcurrency","failStartup","refreshPeriod","downloadTimeout","downloadAttempts","downloadCooldown","maxErrorsPerSource","returnTTL"}
    if any(k not in keys for k in cfg["blocking"]):fail("Campo de bloqueio não suportado no GuardVPN.")
    try:servers=cfg["upstreams"]["groups"]["default"]
    except (TypeError,KeyError):fail("Revise os upstreams na aba Blocky.")
    if not isinstance(servers,list) or not servers or any(x not in ["sing-box:"+str(v[3]) for v in DNS_PROVIDERS.values()] for x in servers) or len(set(servers))!=len(servers):
        fail("Upstream sem encaminhamento pelo túnel. Configure o perfil em Blocky.")
    local=yaml.safe_load(guard_filter(""))
    strategy=cfg["upstreams"].get("strategy","strict")
    if strategy not in ("random","parallel_best","strict") or (strategy in ("random","parallel_best") and len(servers)<2):fail("Estratégia DNS inválida.")
    # Only copy the cache fields supported in the isolated tunnel.
    cache=cfg.get("caching",{})
    if not isinstance(cache,dict):fail("Cache do Blocky inválido.")
    ttl=cache.get("maxTime","1h")
    m=re.fullmatch(r"([0-9]{1,5})([smh])",str(ttl))
    if not m or not 1<=int(m[1])*{"s":1,"m":60,"h":3600}[m[2]]<=86400:
        fail("TTL de cache inválido. Use de 1s a 24h.")
    settings=cache_policy(dict(limit=cache.get("maxItemsCount",10000),prefetch=cache.get("prefetching") is True))
    settings["maxTime"]=ttl
    refs=block_refs(cfg["blocking"])
    if not any(cfg["blocking"].get("denylists",{}).values()):fail("Configure uma lista de bloqueio antes de conectar.")
    local.update(caching=settings,prometheus=GUARD_STATS)
    guard_privacy(local)
    local["blocking"]=cfg["blocking"]
    if local["blocking"].get("blockType","zeroIP") not in ("zeroIP","zeroIp","nxDomain"):
        fail("O túnel requer blockType zeroIP.")
    local["blocking"]["blockType"]="zeroIP"
    if HAGEZI_REF in refs:hagezi_defaults(local)
    # Bind DNS without waiting for a cold relay's upstream probes. Local
    # blocklists still load before serving; bootstrap() verifies real DNS
    # and VPN egress before any public host route is changed.
    local["upstreams"]={"init":{"strategy":"fast"},"timeout":"30s","strategy":strategy,"groups":{"default":[x.replace("sing-box:","127.0.0.1:") for x in servers]}}
    return yaml.safe_dump(local,sort_keys=False)


def guard_canary(port,domain=GUARD_CANARY,*,nx=False):
    rid=secrets.randbelow(65536)
    name=b"".join(bytes([len(x)])+x.encode() for x in domain.split("."))+b"\0"
    query=struct.pack("!HHHHHH",rid,256,1,0,0,0)+name+struct.pack("!HH",1,1)
    with socket.create_connection(("127.0.0.1",port),timeout=budget(3)) as sock:
        sock.sendall(struct.pack("!H",len(query))+query)
        size=struct.unpack("!H",dns_recv_n(sock,2))[0]
        r=dns_recv_n(sock,size)
    if nx:
        if len(r)<len(query):fail("Resposta DNS incompleta.")
        tx,flags,qd,an,_,_=struct.unpack("!HHHHHH",r[:12])
        if (tx!=rid or flags&0x820f!=0x8003 or qd!=1 or an or r[12:len(query)]!=query[12:]):
            fail("O Blocky não respondeu NXDOMAIN para "+domain+". Atualize a integração.")
        return
    if len(r)<len(query)+16:fail("Blocky sem resposta de bloqueio.")
    tx,flags,qd,an,_,_=struct.unpack("!HHHHHH",r[:12])
    pos=len(query)
    if r[pos:pos+2]==b"\xc0\x0c":pos+=2
    elif r[pos:pos+len(name)]==name:pos+=len(name)
    else:fail("Nome DNS de controle divergente.")
    if (tx!=rid or flags&0x820f!=0x8000 or qd!=1 or an!=1 or r[12:len(query)]!=query[12:]
        or r[pos:pos+4]!=b"\0\1\0\1" or r[pos+8:pos+14]!=b"\0\4\0\0\0\0"):
        fail("Blocky não bloqueou "+domain+".")


def default_config(scope,key):
    if scope in GUARD:
        if key=="blocky":return filter_yaml(scope,default_filter("basic"))
        if key=="sing-box":return guard_router(scope,scope in TUN_STACKS)
    if key=="psiphon":
        # Public community Linux profile, gist prashant-shahi/da46caca1186dee4304fd420c0463318.
        return json.dumps(dict(LocalHttpProxyPort=8081,LocalSocksProxyPort=1081,
            ListenInterface="any",DataRootDirectory="/data",PropagationChannelId="FFFFFFFFFFFFFFFF",
            SponsorId="FFFFFFFFFFFFFFFF",RemoteServerListSignaturePublicKey="MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
            RemoteServerListUrl="https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"),indent=2)

    if key=="blocky":
        up=configured_upstream(scope,"https://1.1.1.1/dns-query")
        return f"""upstreams:
  groups:
    default:
      - {up}
ports:
  dns: 5353
  http: 4000
blocking:
  denylists:
    default:
      - https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
  clientGroupsBlock:
    default:
      - default
prometheus:
  enable: true
"""
    if key=="routedns":
        protocol,address=("udp","dnscrypt-proxy:5353") if scope=="dnscrypt-hub" else ("dot","1.1.1.1:853")
        return f'''[resolvers.upstream]
address = "{address}"
protocol = "{protocol}"
[groups.cached]
type = "cache"
resolvers = ["upstream"]
backend = {{type = "memory"}}
[listeners.udp]
address = "0.0.0.0:5353"
protocol = "udp"
resolver = "cached"
[listeners.tcp]
address = "0.0.0.0:5353"
protocol = "tcp"
resolver = "cached"
'''
    if key=="unbound":
        return '''server:
  interface: 0.0.0.0
  port: 5353
  do-ip4: yes
  do-ip6: yes
  do-udp: yes
  do-tcp: yes
  access-control: 0.0.0.0/0 allow
  username: ""
  chroot: ""
  directory: "/data"
  pidfile: ""
  use-syslog: no
  trust-anchor-file: "/usr/share/dns/root.key"
  hide-identity: yes
  hide-version: yes
  qname-minimisation: yes
  harden-dnssec-stripped: yes
'''
    if key=="dnscrypt-proxy":
        return """listen_addresses = ['0.0.0.0:5353']
max_clients = 250
ipv4_servers = true
ipv6_servers = false
dnscrypt_servers = true
doh_servers = true
require_dnssec = true
require_nolog = true
require_nofilter = true
cache = true
[sources.public-resolvers]
urls = ['https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md', 'https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md']
cache_file = '/data/public-resolvers.md'
minisign_key = 'U0zhu61xblqoK2a1r2tjANyXlfw0R8D1n7ab3K3QIEjwnLgO2rvlBDCh'
refresh_delay = 73
"""
    if key=="numa":
        return '''[server]
bind_addr = "0.0.0.0:5353"
api_port = 5380
api_bind_addr = "0.0.0.0"
[proxy]
enabled = false
[dot]
enabled = false
[mobile]
enabled = false
'''
    if key=="tor":
        return "SocksPort 0.0.0.0:9050\nSocksPolicy accept *\nDataDirectory /data\nLog notice stdout\nClientOnly 1\n"
    if key=="arti":
        return '[proxy]\nsocks_listen = "0.0.0.0:9150"\n[storage]\ncache_dir = "/data/cache"\nstate_dir = "/data/state"\n'

    if key=="sing-box":
        backend={"proxy-tor":("tor",9050),"proxy-arti":("arti",9150)}.get(scope)
        outbound={"type":"socks","tag":"egress","server":backend[0],"server_port":backend[1],"version":"5"} if backend else {"type":"direct","tag":"egress"}
        return json.dumps({"log":{"level":"info"},"inbounds":[{"type":"mixed","tag":"proxy","listen":"0.0.0.0","listen_port":1080}],"outbounds":[outbound],"route":{"final":"egress"}},indent=2)
    return None

# Registry API; fixed public registry and authentication endpoints. TLS verified,
# digest verified over actual manifest bytes, config platform cross-checked.
class TLSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if urllib.parse.urlparse(newurl).scheme!="https":fail("Redirecionamento OCI sem TLS.")
        r=super().redirect_request(req,fp,code,msg,headers,newurl)
        if r and urllib.parse.urlparse(req.full_url).netloc!=urllib.parse.urlparse(newurl).netloc:
            r.remove_header("Authorization")
        return r
OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}),TLSRedirect())
ACCEPT=", ".join(("application/vnd.oci.image.index.v1+json","application/vnd.docker.distribution.manifest.list.v2+json","application/vnd.oci.image.manifest.v1+json","application/vnd.docker.distribution.manifest.v2+json"))
from email.utils import parsedate_to_datetime

class SourceError(Problem):
    def __init__(self,message,code=None):
        super().__init__(message)
        self.code=code

_CACHE_LOCK=threading.RLock()
_COOLDOWN={}
_RELEASES={}
_SPECS={}
def source_check(host):
    with _CACHE_LOCK:until=_COOLDOWN.get(host,0)
    if until>time.time():
        raise SourceError(f"{host} · limite de consultas. Tente novamente após {time.strftime('%d/%m %H:%M:%S %Z',time.localtime(until))}.",429)

def source_error(url,error):
    host=urllib.parse.urlsplit(error.geturl() or url).hostname
    h=error.headers or {}
    with error:
        try:detail=error.read(2048).lower()
        except OSError:detail=b""
    limited=error.code==429 or (error.code==403 and (h.get("X-RateLimit-Remaining")=="0" or h.get("Retry-After") or
        any(x in detail or x in str(error.reason).lower().encode() for x in (b"rate limit",b"ratelimit",b"too many requests"))))
    if limited:
        now=time.time();until=now+60
        try:
            v=h.get("Retry-After","")
            if v:until=now+int(v) if v.isdecimal() else parsedate_to_datetime(v).timestamp()
            if h.get("X-RateLimit-Reset") and h.get("X-RateLimit-Remaining")=="0":
                until=max(until,float(h["X-RateLimit-Reset"]))
        except (TypeError,ValueError,OverflowError):pass
        if not now<until<253402300799:until=now+60
        until=min(until,now+3600)
        with _CACHE_LOCK:_COOLDOWN[host]=until
        stamp=time.strftime("%d/%m %H:%M:%S %Z",time.localtime(until))
        raise SourceError(f"{host} · HTTP {error.code} · limite de consultas. Próxima tentativa após {stamp}.",error.code)
    raise SourceError(f"{host} · HTTP {error.code} · "+("acesso recusado." if error.code in (401,403) else "recurso indisponível."),error.code)

def download(url,headers=None,limit=8_000_000,timeout=35):
    u=urllib.parse.urlsplit(url)
    if u.scheme!="https":fail("URL sem TLS.")
    source_check(u.hostname)
    try:
        with OPENER.open(urllib.request.Request(url,headers=headers or {}),timeout=timeout) as res:
            data=res.read(limit+1)
            if len(data)>limit:fail("Resposta remota excede o limite.")
            return data,res.headers
    except urllib.error.HTTPError as e:source_error(url,e)
    except (urllib.error.URLError,TimeoutError,OSError) as e:
        raise SourceError(f"{u.hostname} · conexão indisponível ({type(e).__name__}).")

def stable_tag(github):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",github):fail("Repositório inválido.")
    with _CACHE_LOCK:cached=_RELEASES.get(github)
    if cached and cached[0]>time.monotonic():return cached[1]
    url="https://github.com/"+github+"/releases/latest"
    source_check("github.com")
    try:
        with OPENER.open(urllib.request.Request(url,headers={"User-Agent":"PrivManager/"+VERSION},method="HEAD"),timeout=20) as response:
            target=urllib.parse.urlsplit(response.geturl())
            prefix="/"+github+"/releases/tag/"
            if target.scheme!="https" or target.netloc!="github.com" or not target.path.lower().startswith(prefix.lower()):
                fail("github.com · versão estável não identificada. Informe a tag OCI publicada.")
            t=target.path[len(prefix):]
    except urllib.error.HTTPError as e:source_error(url,e)
    except (OSError,urllib.error.URLError) as e:raise SourceError("github.com · falha ao consultar a versão. Informe a tag OCI publicada.")
    if not re.fullmatch(r"v?[0-9]+[.][0-9]+(?:[.][0-9]+){0,2}",t):fail("github.com · versão estável não confirmada. Informe uma tag OCI publicada.")
    with _CACHE_LOCK:_RELEASES[github]=(time.monotonic()+900,t)
    return t

def registry(repo,tag,architecture=None):
    if repo not in {a.get("image",a.get("base")) for a in CATALOG.values()}:fail("Registro fora do catálogo.")
    if not isinstance(tag,str) or not TAG.fullmatch(tag):fail("Tag OCI inválida.")
    registry_host,path=repo.split("/",1)
    host,tokenurl,service=({"ghcr.io":("ghcr.io","https://ghcr.io/token","ghcr.io"),"docker.io":("registry-1.docker.io","https://auth.docker.io/token","registry.docker.io")})[registry_host]
    base=f"https://{host}/v2/{path}/"
    token=read_json(download(tokenurl+"?"+urllib.parse.urlencode({"service":service,"scope":f"repository:{path}:pull"}))[0]).get("token")
    if not isinstance(token,str):fail("Token OCI público indisponível.")
    headers={"Authorization":"Bearer "+token,"Accept":ACCEPT}
    def fetch(kind,ref):
        body,h=download(base+kind+"/"+ref,headers)
        sha="sha256:"+hashlib.sha256(body).hexdigest()
        if digest(ref) and ref!=sha:fail("Digest recebido diverge da referência.")
        if h.get("Docker-Content-Digest") and h["Docker-Content-Digest"]!=sha:fail("Digest do registro diverge do conteúdo.")
        return read_json(body),sha
    obj,sha=fetch("manifests",tag)
    a,v=architecture or arch_info()
    if isinstance(obj.get("manifests"),list):
        choices=[]
        for item in obj["manifests"]:
            p=item.get("platform") or {}
            if p.get("os")=="linux" and p.get("architecture")==a and (not v or p.get("variant")==v) and digest(item.get("digest")):choices.append(item["digest"])
        if not choices:fail(f"Imagem não oferece Linux/{a}{('/'+v) if v else ''} na tag {tag}.")
        obj,sha=fetch("manifests",choices[0])
    conf=(obj.get("config") or {}).get("digest")
    if not digest(conf):fail("Manifesto sem configuração OCI válida.")
    c,_=fetch("blobs",conf)
    if c.get("os")!="linux" or c.get("architecture")!=a or (v and c.get("variant") not in (None,"",v)):fail("Arquitetura OCI incompatível.")
    labels=(c.get("config") or {}).get("Labels") or {}
    return dict(repo=repo,tag=tag,digest=sha,ref=repo+"@"+sha,architecture=a,version=str(labels.get("org.opencontainers.image.version",""))[:120],signature="Digest verificado; assinatura independente não verificada.")

def resolve_spec(key,tag=None):
    c=CATALOG[key];repo=c.get("image",c.get("base"));tag=tag or c["tag"]
    if not isinstance(tag,str) or not TAG.fullmatch(tag):fail("Tag OCI inválida.")
    cache_key=(repo,tag,arch_info())
    with _CACHE_LOCK:cached=_SPECS.get(cache_key)
    if cached and cached[0]>time.monotonic():
        return {**cached[1],"origin":"Cache da sessão · até 5 minutos"}
    auto=tag=="stable-auto"
    if auto:
        t=stable_tag(c["source"].removeprefix("https://github.com/"))
        choices=list(dict.fromkeys((t,t.removeprefix("v"),"v"+t.removeprefix("v"))))
    else:choices=[tag]
    for candidate in choices:
        try:spec=registry(repo,candidate)
        except SourceError as e:
            if e.code==404 and candidate!=choices[-1]:continue
            raise
        spec["origin"]="Versão estável · GitHub" if auto else "Tag OCI"
        with _CACHE_LOCK:
            if len(_SPECS)>=128:_SPECS.clear()
            _SPECS[cache_key]=(time.monotonic()+300,spec.copy())
        return spec


PSI_REPO="Psiphon-Labs/psiphon-tunnel-core-binaries"
def psi_meta(path):
    raw,_=download("https://api.github.com/repos/"+PSI_REPO+path,
                   headers={"User-Agent":"Priv-Manager/"+VERSION,"Accept":"application/vnd.github+json"})
    try:
        obj=json.loads(raw)
        if isinstance(obj,dict):return obj
    except (ValueError,RecursionError):pass
    fail("Resposta inválida do GitHub para o Psiphon.")

def psi_file(arch):
    suffix={"amd64":"x86_64","arm64":"arm64"}.get(arch)
    if not suffix:fail("Arquitetura sem receita Psiphon.")
    return "linux/psiphon-tunnel-core-"+suffix

def psi_binary(arch,commit):
    if not re.fullmatch("[0-9a-f]{40}",commit):fail("Revisão inválida do Psiphon.")
    url=f"https://raw.githubusercontent.com/{PSI_REPO}/{commit}/{psi_file(arch)}"
    data,_=download(url,limit=150_000_000,timeout=90)
    if (len(data)<64 or data[:7]!=b"\x7fELF\x02\x01\x01" or
            int.from_bytes(data[18:20],"little")!={"amd64":62,"arm64":183}[arch]):
        fail("O arquivo Psiphon não é um ELF compatível com esta arquitetura.")
    return data

# One anonymous temporary file. The OS releases it on process exit.
def expire_psi(key,entry):
    with _CACHE_LOCK:
        if _PSI_CACHE.get(key) is entry:
            _PSI_CACHE.pop(key).close()

_PSI_CACHE={}
def psi_pin(arch):
    name=psi_file(arch)
    rev=psi_meta("/commits/master").get("sha")
    if not isinstance(rev,str) or not re.fullmatch("[0-9a-f]{40}",rev):fail("Revisão Psiphon indisponível.")
    obj=psi_meta("/contents/"+name+"?ref="+rev)
    if obj.get("type")!="file" or obj.get("path")!=name or type(obj.get("size"))!=int or not 64<=obj["size"]<=150_000_000:
        fail("Binário Linux ausente ou inválido no repositório Psiphon.")
    data=psi_binary(arch,rev)
    blob=hashlib.sha1(f"blob {len(data)}\0".encode(),usedforsecurity=False)
    blob.update(data)
    if len(data)!=obj["size"] or blob.hexdigest()!=obj.get("sha"):
        fail("Binário diferente do objeto publicado no GitHub. Instalação cancelada.")
    checksum=hashlib.sha256(data).hexdigest()
    with _CACHE_LOCK:
        for old in _PSI_CACHE.values():old.close()
        _PSI_CACHE.clear()
        key=(arch,rev,checksum)
        entry=tempfile.TemporaryFile()
        try:
            entry.write(data);entry.seek(0)
        except BaseException:
            entry.close();raise
        _PSI_CACHE[key]=entry
        timer=threading.Timer(600,expire_psi,(key,entry))
        timer.daemon=True;timer.start()
    return dict(commit=rev,checksum=checksum)

def mac_share():
    p=Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local/share"))/"priv-manager"/"oci"/"instances"
    if not p.resolve().is_relative_to(Path.home().resolve()) or p.resolve()!=p:
        fail("No Mac use um diretório de dados pessoal, sem links.")
    safe_path(p)
    return p

def machine_info(binary):
    rows=read_json(run([binary,"machine","inspect",MACHINE]).stdout)
    if not isinstance(rows,list) or len(rows)!=1 or not isinstance(rows[0],dict):fail("Máquina Podman inválida.")
    item=rows[0]
    if item.get("Name")!=MACHINE or item.get("Rootful") is not False:
        fail("A VM priv-manager deve ser local e rootless.")
    return item

def machine_endpoint(binary):
    item=machine_info(binary)
    if str(item.get("State")).lower()!="running":fail("VM priv-manager parada. Execute --install.")
    raw=((item.get("ConnectionInfo") or {}).get("PodmanSocket") or {}).get("Path")
    if not isinstance(raw,str) or not raw.startswith("/"):fail("Socket local da VM indisponível.")
    try:st=Path(raw).lstat()
    except OSError:fail("Socket da VM inacessível.")
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid!=os.getuid():fail("Socket da VM inseguro.")
    return "--url=unix://"+raw

def prepare_engine():
    binary=tool("podman") or fail("Podman ausente.")
    if not MAC:
        missing=[x for x in ("newuidmap","newgidmap") if not tool(x)]
        if missing:print("[!] Pré-requisitos do host ausentes: "+", ".join(missing)+". Nenhum pacote nativo será instalado.",flush=True)
    if MAC:
        target=mac_share()
        machines=run([binary,"machine","list","--format","{{.Name}}"]).stdout.splitlines()
        if MACHINE not in machines:
            print("Criar VM Linux priv-manager e compartilhar o diretório de instâncias",target)
            if not sys.stdin.isatty():fail("Crie a VM no terminal interativo.")
            if input("Continuar? [s/N] ").strip().lower() not in ("s","sim"):fail("Criação cancelada.")
            private_dir(target.parent);private_dir(target)
            run([binary,"machine","init","--rootful=false","--volume",f"{target}:{target}",MACHINE],1800)
        vm=machine_info(binary)
        if str(vm.get("State")).lower()!="running":
            run([binary,"machine","start","--update-connection=false",MACHINE],300)
        private_dir(target)
        # Prove a fresh file is visible through the actual share.
        with tempfile.NamedTemporaryFile(dir=target,prefix=".share-") as f:
            run([binary,"machine","ssh",MACHINE,"test -r "+shlex.quote(f.name)])
    c=Runtime().require()
    print("[OK] Podman rootless · cgroups v2 · "+c["system"])
    if not MAC:
        for x in ("newuidmap","newgidmap","nmcli","ip","pasta","tun2proxy-bin"):
            print(("[OK] " if tool(x) else "[ ] ")+x)

class PendingSources(Exception):
    def __init__(self,jobs):self.jobs=jobs

class Runtime:
    def image_inventory(self):
        return {as_id(x) for x in self.pm("images","-aq","--no-trunc").stdout.split()}

    def __init__(self):self.podman=tool("podman");self.systemctl=None if MAC else tool("systemctl");self.journalctl=None if MAC else tool("journalctl")
    def pm(self,*a,timeout=45,check=True):
        if not self.podman:fail("Podman ausente.")
        endpoint=machine_endpoint(self.podman) if MAC else "--remote=false"
        return run([self.podman,endpoint,*a],timeout,check)
    def sc(self,*a,timeout=45,check=True):
        if not self.systemctl:fail("systemd de usuário indisponível.")
        return run([self.systemctl,"--user","--no-pager","--no-ask-password",*a],timeout,check)
    def capabilities(self):
        info=os_info();report={**info,"podman":None,"rootless":False,"cgroups":None,"systemd":False,"quadlet":False,"linger":None,"error":""}
        if not self.podman:
            report["error"]="Podman não encontrado.";return report
        try:
            d=read_json(self.pm("info","--format","json",timeout=20).stdout)
            host=d.get("host") or d.get("Host") or {};security=host.get("security") or host.get("Security") or {}
            report["podman"]=str((d.get("version") or {}).get("Version") or (d.get("version") or {}).get("version") or self.pm("--version").stdout.strip())
            report["network"]={k:host.get(k) for k in ("rootlessNetworkCmd","networkBackend")}
            report["rootless"]=security.get("rootless") is True
            report["cgroups"]=str(host.get("cgroupVersion") or host.get("cgroupsVersion") or "")
            report["storage"]=(d.get("store") or {}).get("graphRoot","")
            if self.systemctl:
                report["systemd"]=self.sc("show-environment",check=False,timeout=6).returncode==0
            if report["systemd"] and report["cgroups"]=="v2":
                generators=[Path(p)/"podman-user-generator" for p in ("/usr/lib/systemd/user-generators","/usr/local/lib/systemd/user-generators","/lib/systemd/user-generators")]
                report["quadlet"]=any(p.is_file() and os.access(p,os.X_OK) for p in generators)
                # Quadlet may be installed through a different systemd search path.
                if not report["quadlet"]:
                    x=self.pm("quadlet","--help",check=False,timeout=6)
                    report["quadlet"]=x.returncode==0 and "quadlet" in x.stdout.lower()
            log=None if MAC else tool("loginctl")
            if log:
                p=run([log,"show-user",str(os.getuid()),"--property=Linger","--value"],5,False)
                if p.returncode==0:report["linger"]=p.stdout.strip()=="yes"
            if not report["rootless"]:report["error"]="Backend não confirmou execução rootless."
        except Problem as e:report["error"]=str(e)
        return report
    def require(self):
        c=self.capabilities()
        if not c["rootless"]:fail(c["error"] or "Podman rootless necessário.")
        if c["cgroups"]!="v2":fail("cgroups v2 necessário para limites de recursos do perfil seguro.")
        return c
    def exists(self,kind,name):
        p=self.pm(kind,"exists",name,check=False)
        if p.returncode not in (0,1):fail(f"Não foi possível verificar {kind}: {p.stderr[-1500:]}")
        return p.returncode==0
    def inspect(self,kind,name):
        if not self.exists(kind,name):return None
        for attempt in range(2):
            r=self.pm(kind,"inspect",name,check=False)
            if r.returncode==0:
                a=read_json(r.stdout)
                if not isinstance(a,list) or len(a)!=1 or not isinstance(a[0],dict):fail("Inventário OCI inesperado.")
                return a[0]
            missing=kind=="container" and re.search(r"no such container|no container with (?:name|id)|container .* does not exist",r.stderr,re.I)
            if missing:
                if not self.exists(kind,name):return None
                if attempt==0:continue
            fail(f"podman: código {r.returncode}\n{(r.stderr or r.stdout)[-3200:]}")
        fail("Inventário OCI instável.")
    def fetch(self,spec,key,owner,options,work):
        if key=="digitdns" and tool("cosign"):
            run([tool("cosign"),"verify","--certificate-identity-regexp",r"^https://github\.com/digitrob/DigitDNS/\.github/workflows/docker\.yml@refs/(heads|tags)/[^ ]+$","--certificate-oidc-issuer","https://token.actions.githubusercontent.com",spec["ref"]],120)
            spec["signature"]="Cosign: identidade do workflow e emissor verificados."
        self.pm("pull","--tls-verify=true",spec["ref"],timeout=900)
        image=self.inspect("image",spec["ref"])
        if not image:fail("Imagem não encontrada após pull.")
        if image.get("Architecture")!=spec["architecture"] or image.get("Os")!="linux":fail("Imagem baixada não corresponde à arquitetura.")
        if spec["ref"] not in (image.get("RepoDigests") or []):
            # Some Podman versions normalize docker.io/library references; require digest match.
            if not any(x.endswith("@"+spec["digest"]) and x.split("@")[0]==spec["repo"] for x in image.get("RepoDigests") or []):
                fail("Imagem baixada sem RepoDigest esperado.")
        if "base" not in CATALOG[key]:return "sha256:"+as_id(image.get("Id"))
        package=CATALOG[key]["packages"]
        recipe=f"FROM {spec['ref']}\n"
        if spec["repo"].endswith("/alpine"):
            recipe+=f"RUN apk add --no-cache {package}\n"
        else:
            recipe+=f"RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {package} && rm -rf /var/lib/apt/lists/*\n"

        if key=="psiphon":
            commit=options.get("commit","");checksum=options.get("checksum","")
            if not re.fullmatch(r"[0-9a-f]{40}",commit) or not HEX.fullmatch(checksum):fail("Informe commit de 40 hex e SHA-256 verificável do binário Psiphon.")
            with _CACHE_LOCK:entry=_PSI_CACHE.pop((spec["architecture"],commit,checksum),None)
            if entry is None:data=psi_binary(spec["architecture"],commit)
            else:
                with entry:data=entry.read(150_000_001)
            if hashlib.sha256(data).hexdigest()!=checksum:fail("SHA-256 do Psiphon diverge do plano confirmado.")
            atomic(work/"psiphon",data)
            recipe+="COPY psiphon /usr/local/bin/psiphon\nRUN chmod 0755 /usr/local/bin/psiphon\n"
        if key=="arti":
            recipe+="RUN test -x /usr/bin/arti && test -x /usr/bin/lyrebird\n"
        recipe+="LABEL io.priv-manager.build="+owner+"\n"
        atomic(work/"Containerfile",recipe)
        local=f"localhost/priv-manager-{owner}-{key}:{secrets.token_hex(6)}"
        self.pm("build","--pull=never","--force-rm","--layers=false","--network=private","--tag",local,"--file",str(work/"Containerfile"),str(work),timeout=1800)
        image=self.inspect("image",local)
        if not image or image.get("Architecture")!=spec["architecture"]:fail("Build local não confirmado.")
        return "sha256:"+as_id(image.get("Id"))

def safe_path(p):
    p=str(p)
    if any(c in p for c in '\n\r\x00:%"\\') or not p.startswith("/"):
        fail("Caminho incompatível com montagens/Quadlet. Use um diretório absoluto sem caracteres de controle, dois-pontos, aspas ou %.")
    return p
def qquote(s):
    # systemd's parser accepts double-quoted words; no arbitrary specifiers.
    s=str(s)
    if any(c in s for c in "\n\r\x00%"):fail("Argumento Quadlet inválido.")
    return '"'+s.replace("\\","\\\\").replace('"','\\"')+'"'
def psiphon_config(raw):
    # Keep the persistent configuration untouched. The temporary client must
    # share the network namespace with Sing-box and listen only on loopback.
    current=read_json(raw)
    expected=read_json(default_config("guardvpn","psiphon"))
    for field in ("SponsorId","PropagationChannelId"):
        if isinstance(current,dict) and isinstance(current.get(field),str) and re.fullmatch("[a-zA-Z0-9_-]{1,128}",current[field]):
            expected[field]=current[field]
    if current!=expected:
        fail("Configuração personalizada do Psiphon incompatível com o túnel. Preserve uma cópia antes de restaurar o padrão.")
    current["ListenInterface"]=""
    return json.dumps(current,indent=2)

def psiphon_bootstrap():
    # The official server list must be reachable before the DNS tunnel exists.
    # Resolve its host once and pin the mapping only inside this container.
    result=run([tool("getent") or fail("getent ausente."),"ahostsv4","s3.amazonaws.com"],15)
    for row in result.stdout.splitlines():
        try:ip=ipaddress.IPv4Address(row.split()[0])
        except (IndexError,ValueError):continue
        if ip.is_global and not ip.is_multicast:
            return ["--add-host","s3.amazonaws.com:"+str(ip)]
    fail("O endereço inicial da lista de servidores Psiphon não foi resolvido.")

def psiphon_connected(raw):
    # Only the latest Tunnels event counts. Never persist the logs in history.
    active=False
    for line in raw.splitlines():
        try:event=json.loads(line)
        except ValueError:continue
        if isinstance(event,dict) and event.get("noticeType")=="Tunnels":
            data=event.get("data")
            count=data.get("count") if isinstance(data,dict) else None
            active=type(count) is int and count>0
    return active

def exit_ip(data):
    if not isinstance(data,dict) or not isinstance(data.get("IP"),str):fail("Resposta de saída inválida.")
    try:addr=ipaddress.ip_address(data["IP"])
    except ValueError:fail("IP de saída inválido.")
    if not addr.is_global or addr.is_multicast:fail("IP de saída não público.")
    return str(addr)

def validate_config(key,text):
    if not isinstance(text,str) or not text.strip() or len(text.encode())>256_000 or "\x00" in text:fail("Configuração ausente ou demasiado grande.")
    try:
        if key=="tor":
            directives=[x.split() for x in text.splitlines() if x.strip() and not x.lstrip().startswith("#")]
            if not any(x[0].lower()=="socksport" and len(x)>1 for x in directives):fail("O perfil Tor requer SocksPort.")
            if any(not re.fullmatch("[A-Za-z_][A-Za-z_0-9]*",x[0]) or len(x)<2 for x in directives):fail("Diretiva Tor incompleta.")
        if key in ("routedns","dnscrypt-proxy","numa","arti"):tomllib.loads(text)
        if key in ("psiphon","sing-box"):
            d=json.loads(text)
            if key=="psiphon":
                if not isinstance(d,dict):fail("Configuração do Psiphon inválida.")
                if d.get("ListenInterface")!="any" or d.get("DataRootDirectory")!="/data" or d.get("LocalSocksProxyPort")!=1081 or d.get("LocalHttpProxyPort")!=8081:fail("Psiphon: preserve portas, ListenInterface e DataRootDirectory do modelo.")
                if not d.get("PropagationChannelId") or not d.get("SponsorId") or not (d.get("RemoteServerListUrl") or d.get("RemoteServerListURLs") or d.get("RemoteServerListUrls") or d.get("TargetServerEntry")):fail("Forneça a configuração válida do cliente Psiphon, canal, patrocinador e origem de servidores.")
            if not isinstance(d,dict):fail("JSON precisa ser um objeto.")

            if key=="sing-box" and any(not isinstance(d.get(field),list) or not d[field] or not all(isinstance(x,dict) and isinstance(x.get("type"),str) for x in d[field]) for field in ("inbounds","outbounds")):fail("Entradas e saídas do Sing-box inválidas.")
            if key=="sing-box" and any(isinstance(x,dict) and x.get("type") in ("tun","tproxy","redirect") for x in d.get("inbounds",[])):fail("Este perfil aceita somente proxies explícitos; TUN/TPROXY do host não é suportado.")
        if key=="blocky":
            try:
                import yaml
                try:cfg=yaml.safe_load(text)
                except (yaml.YAMLError,RecursionError):fail("YAML inválido no Blocky.")
                if not isinstance(cfg,dict) or not isinstance(cfg.get("upstreams"),dict) or not isinstance(cfg["upstreams"].get("groups"),dict) or not cfg["upstreams"]["groups"].get("default"):fail("Informe upstreams.groups.default no Blocky.")
            except ImportError:fail("PyYAML ausente no ambiente de execução.")
    except (ValueError,TypeError) as e:fail("Configuração inválida: "+str(e))
    return text
def legacy_inventory():
    sc=tool("systemctl")
    rows=[]
    units={key:key if key.endswith((".service",".timer")) else key+".service" for key in LEGACY}
    services={}
    if sc:
        try:
            p=run([sc,"--system","--no-pager","--no-ask-password","show",*units.values(),"--property=Id,Names,LoadState,ActiveState,UnitFileState"],8,False)
            for chunk in p.stdout.split("\n\n"):
                d=dict(x.split("=",1) for x in chunk.splitlines() if "=" in x)
                svc=d.get("LoadState","desconhecido")
                if svc=="loaded":svc=" · ".join([svc,d.get("ActiveState","?"),d.get("UnitFileState","?")])
                for name in [d.get("Id"),*d.get("Names","").split()]:services[name]=svc
        except Problem:pass
    for key,unit in units.items():
        svc=services.get(unit,"desconhecido")
        paths=[str(p) for p in (Path("/opt/guardvpn")/key,Path("/etc")/key,Path("/usr/lib/systemd/system")/unit,Path("/etc/systemd/system")/unit) if p.exists()]
        executable=tool(key) if key in CATALOG or key=="portmaster" else None
        if executable:paths.append(executable)
        if paths or svc.startswith("loaded"):rows.append(dict(key=key,unit=svc,paths=paths))
    for key in ("lynis","rkhunter","clamscan"):
        p=tool(key)
        if p:rows.append(dict(key=key,unit="Legado",paths=[p]))
    return rows

# GNOME's session settings are a user-level integration, separate from OCI.
PROXY_SCHEMA="org.gnome.system.proxy"
# Only these settings are touched. PAC URLs, passwords and usernames are never
# read or overwritten. Mode changes last to minimize transitional state.
GNOME_KEYS=("ignore-hosts","use-same-proxy","http/host","http/port","http/enabled",
            "http/use-authentication","https/host","https/port","ftp/host",
            "ftp/port","socks/host","socks/port","mode")
def proxy_schema(k):
    if k not in GNOME_KEYS:fail("Chave de proxy fora da lista permitida.")
    if "/" not in k:return PROXY_SCHEMA,k
    group,key=k.split("/",1);return PROXY_SCHEMA+"."+group,key

def route_digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()

class GnomeSettings:
    def __init__(self):
        native=Path("/usr/bin/gsettings")
        self.bin=str(native) if os.access(native,os.X_OK) else tool("gsettings")
    def profile(self):
        return {"dconf":os.environ.get("DCONF_PROFILE",""),"backend":os.environ.get("GSETTINGS_BACKEND","")}
    def available(self):
        if MAC:return False,"Integração GNOME exclusiva do Linux."
        if not self.bin:return False,"gsettings não encontrado."
        desktop=os.environ.get("XDG_CURRENT_DESKTOP","")+":"+os.environ.get("DESKTOP_SESSION","")
        if "gnome" not in desktop.lower() and "bluefin" not in desktop.lower():
            return False,"Sessão GNOME não identificada. Abra o gerenciador no terminal da sessão gráfica GNOME."
        if self.profile()["backend"] not in ("","dconf"):
            return False,"Backend GSettings não persistente ou diferente do dconf."
        gdbus=tool("gdbus")
        address=os.environ.get("DBUS_SESSION_BUS_ADDRESS","")
        runtime=os.environ.get("XDG_RUNTIME_DIR","")
        if gdbus:
            try:
                q=run([gdbus,"call","--session","--dest","org.freedesktop.DBus","--object-path","/org/freedesktop/DBus","--method","org.freedesktop.DBus.GetId"],5,False)
                if q.returncode:return False,"Barramento D-Bus da sessão indisponível."
            except Problem:return False,"Barramento D-Bus da sessão indisponível."
        elif not address and not (runtime and (Path(runtime)/"bus").is_socket()):
            return False,"Barramento D-Bus da sessão não identificado."
        return True,""
    def require(self):
        ok,reason=self.available()
        if not ok:fail(reason)
    def get(self,k):
        s,key=proxy_schema(k)
        p=run([self.bin,"get",s,key],5)
        raw=p.stdout.strip()
        if not raw or len(raw)>16000 or "\x00" in raw:fail("Valor inválido de GSettings: "+k)
        return raw
    def snapshot(self):
        self.require()
        return {k:self.get(k) for k in GNOME_KEYS}
    def check_writable(self,keys):
        self.require()
        for k in keys:
            s,key=proxy_schema(k)
            if run([self.bin,"writable",s,key],5).stdout.strip()!="true":
                fail("Preferência GNOME bloqueada: "+k)
    def set(self,k,value):
        if not isinstance(value,str) or len(value)>16000 or "\x00" in value:fail("Valor GSettings inválido.")
        s,key=proxy_schema(k)
        run([self.bin,"set",s,key,value],6)
        if self.get(k)!=value:fail("GNOME não confirmou a alteração de "+k+".")

class SessionProxy:
    def __init__(self,root,settings=None):
        self.path=Path(root)/"session-proxy.json"
        self.settings=settings or GnomeSettings()
    def load(self):
        if not self.path.exists() and not self.path.is_symlink():return None
        d=read_json(regular(self.path,512000).decode())
        if not isinstance(d,dict) or d.get("schema")!=1 or d.get("phase") not in ("active","pending") or not isinstance(d.get("iid"),str):
            fail("Registro do proxy GNOME inválido. Preserve o arquivo para recuperação.")
        parse_instance(d["iid"])
        for group in ("original","desired","previous"):
            v=d.get(group)
            if not isinstance(v,dict) or set(v)!=set(GNOME_KEYS) or any(not isinstance(x,str) or len(x)>16000 or "\x00" in x for x in v.values()):
                fail("Backup das preferências GNOME inválido.")
        if not isinstance(d.get("profile"),dict):fail("Perfil GNOME inválido.")
        return d
    def profile_guard(self,journal):
        if journal and journal["profile"]!=self.settings.profile():
            fail("O perfil GSettings da sessão mudou. Restaure no perfil original.")
    def conflicts(self,journal,current):
        previous=journal["previous"] if journal["phase"]=="pending" else journal["desired"]
        return [k for k in GNOME_KEYS if current[k] not in (journal["original"][k],journal["desired"][k],previous[k])]
    def observe(self):
        j=self.load();self.profile_guard(j)
        current=self.settings.snapshot()
        return j,current,route_digest([j,current,self.settings.profile()])
    def report(self):
        j=None
        try:
            j=self.load()
            ok,reason=self.settings.available()
            status={"available":ok,"reason":reason,"active":False,"managed":bool(j),"phase":j["phase"] if j else None,
                    "iid":j["iid"] if j else None,"conflicts":[],"mode":None,"backup":str(self.path) if j else None}
            if not ok:return status
            self.profile_guard(j)
            v=self.settings.snapshot()
            status["mode"]=v["mode"]
            if j:
                status["active"]=j["phase"]=="active" and v==j["desired"]
                status["conflicts"]=self.conflicts(j,v)
                status["changed"]=v!=j["desired"]
            return status
        except (Problem,OSError,ValueError) as e:
            return dict(available=False,reason=str(e)[:300],managed=bool(j) or self.path.exists(),active=False,iid=j.get("iid") if j else None,mode=None,conflicts=[])
    def _write(self,current,target):
        keys=[k for k in GNOME_KEYS if current[k]!=target[k]]
        self.settings.check_writable(keys)
        for k in keys:
            if self.settings.get(k)!=current[k]:
                fail("Preferência alterada fora do painel durante a operação: "+k)
            self.settings.set(k,target[k])
        if self.settings.snapshot()!=target:fail("As preferências GNOME não coincidem com o plano.")
    def prepare(self,action):
        if action!="proxy-local":fail("Apenas restauração de preferências antigas.")
        j,cur,stamp=self.observe()
        if not j:fail("Não há preferências GNOME salvas pelo Priv Manager para restaurar.")
        conflicts=self.conflicts(j,cur) if j else []
        if conflicts:fail("Preferências alteradas externamente: "+", ".join(conflicts)+". Use a restauração explícita de valores anteriores se desejar sobrescrevê-las.")

        return stamp,conflicts
    def apply(self,action,stamp):
        if action!="proxy-local":fail("Apenas restauração de preferências antigas.")
        j,cur,actual=self.observe()
        if actual!=stamp:fail("Preferências GNOME mudaram após o plano. Verifique novamente.")
        if not j:fail("Não existe backup.")
        conflicts=self.conflicts(j,cur)
        if conflicts:fail("Preferências externas detectadas; restauração interrompida.")
        # Keep the journal until all keys are restored, including after a crash.
        self._write(cur,j["original"])
        self.path.unlink()
        return "Preferências GNOME anteriores restauradas. Os serviços Podman permanecem independentes."

def metric_counts(raw):
    # A family can have multiple labeled series. Never add two families
    # measuring the same responses. Drop labels before storing any samples.
    counts={}
    for line in raw.splitlines():
        if not line.startswith(b"blocky_"):continue
        match=re.fullmatch(rb'blocky_(query_total|response_total|client_response_total|cache_hits_total|cache_hit_count)(\{.*\})?[ \t]+([^ \t]+)(?:[ \t]+[0-9]+)?[ \t]*',line)
        if not match:continue
        family,labels,value=match.groups()
        try:n=float(value)
        except ValueError:fail("Contador inválido.")
        if not n.is_integer() or n<0:fail("Contador inválido.")
        counts[family]=counts.get(family,0)+int(n)
        if family in (b'response_total',b'client_response_total') and re.search(rb'(?:^|[{,])\s*(?:response_type|type|reason)="blocked(?:[ "])',labels or b'',re.I):
            counts[family+b'_blocked']=counts.get(family+b'_blocked',0)+int(n)
    if not counts:fail("Métricas do Blocky indisponíveis.")
    responses=b'client_response_total' if b'client_response_total' in counts else b'response_total'
    return (counts.get(b'query_total',counts.get(responses)),counts.get(responses+b'_blocked',0),
            counts.get(b'cache_hits_total',counts.get(b'cache_hit_count')))

def guard_metrics(raw):
    _,blocked,hits=metric_counts(raw)
    return hits,blocked

def guard_stats(port):
    return guard_metrics(read_metrics(port))

def read_metrics(port):
    import http.client
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=budget(4))
    try:
        conn.request("GET","/metrics",headers={"Accept":"text/plain"})
        response=conn.getresponse()
        if response.status==200:
            raw=response.read(2_000_001)
            if len(raw)<=2_000_000:
                return raw
    except (ValueError,OverflowError,OSError,http.client.HTTPException):pass
    finally:conn.close()
    fail("Métricas de cache indisponíveis. Revise o perfil em Blocky.")

def dns_sample(raw):
    values=metric_counts(raw)
    if values[0] is None:fail("Contador de consultas ausente.")
    return values

def blocky_source(manager,scope,j):
    t=manager.tunnel
    if j:
        if j["scope"]!=scope:
            return None,"Outro perfil está conectado. Atualize a conexão."
        if j["phase"]!="active":
            return None,"Conexão em preparação ou recuperação."
        block=t.owned(j,"blocky")
        if not block or not block.get("State",{}).get("Running"):
            return None,"O Blocky do túnel está parado. Teste a conexão."
        port=j.get("metrics_port")
        if not port:
            relay=t.owned(j,TUN_STACKS[scope]) or {}
            ports=(relay.get("NetworkSettings") or {}).get("Ports") or {}
            for entry in ports.get("4000/tcp") or []:
                if entry.get("HostIp")=="127.0.0.1" and str(entry.get("HostPort","")).isdigit():
                    port=int(entry["HostPort"]);break
        if not port or not 1024<=port<=65535:
            return None,"Sessão sem porta de métricas. Desconecte e conecte novamente."
        return (port,"TUN",j["uuid"]+block["Id"]),""
    iid=instance(scope,"blocky")
    row=manager.records.get(iid)
    if row and not row.get("tunnel_only"):
        block=manager.owned(iid)
        if block and block.get("State",{}).get("Running"):
            port=next(x["host"] for x in slots(scope,"blocky") if x["internal"]==4000)
            return (port,"Blocky local",block["Id"]),""
    return None,"Conecte o perfil para iniciar a coleta de DNS."

def dns_history(samples,now,counters,identity,period,*,append=True):
    # Keep only counters in RAM. Ignore gaps and restarts.
    while samples and samples[0][0]<now-604800:samples.popleft()
    if append and (not samples or now-samples[-1][0]>=15 or samples[-1][2]!=identity):
        samples.append((now,counters,identity))
    series=[[None]*24 for _ in range(3)]
    totals=[0,0,0]
    prev=None
    for stamp,current,source in samples:
        if stamp<now-period:continue
        if prev and source==prev[2] and 0<stamp-prev[0]<=100:
            delta=[a-b if a is not None and b is not None else None for a,b in zip(current,prev[1])]
            if min(x for x in delta if x is not None)>=0:
                k=min(23,int(24*(stamp-now+period)/period))
                for i,value in enumerate(delta):
                    if value is not None:series[i][k]=(series[i][k] or 0)+value
                totals=[a+b if a is not None and b is not None else None for a,b in zip(totals,delta)]
        prev=stamp,current,source
    return dict(bins=series[0],series=series,totals=totals if any(v is not None for v in series[0]) else None,current=counters)

def exit_country(addr,*,details=False):
    try:ip=str(ipaddress.ip_address(addr))
    except (ValueError,TypeError):return None
    binary=tool("mmdblookup")
    if not binary:return None
    roots=(Path.home()/".local/share/GeoIP",Path("/usr/share/GeoIP"),Path("/var/lib/GeoIP"))
    for field in ("country","registered_country"):
        for root in roots:
            path=root/"GeoLite2-Country.mmdb"
            try:
                if not path.is_file():continue
                out=run([binary,"--file",path,"--ip",ip,field,"iso_code"],2,False)
                match=re.search(r'"([A-Z]{2})"',out.stdout)
                if out.returncode==0 and match and match[1] not in ("XX","ZZ"):
                    return (match[1],field) if details else match[1]
            except (Problem,OSError):continue
    return None

# DB-IP Country Lite (CC BY 4.0). Store IPv4 ranges only: the HTTPS
# egress probe explicitly uses --ipv4. No queries containing the exit IP.
_GEO_RETRY={}
_GEO_REC=struct.Struct("!II2s")
def country_index(raw):
    import gzip,io,zlib
    packed=bytearray()
    previous=-1
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            size=0
            while True:
                line=stream.readline(192)
                if not line:break
                size+=len(line)
                if len(line)>=192 or size>110_000_000:fail("Base de países excede o limite.")
                left,right,code=line.strip().split(b",")
                if b":" in left:continue
                a,b=(int.from_bytes(socket.inet_aton(v.decode("ascii")),"big") for v in (left,right))
                if not re.fullmatch(b"[A-Z]{2}",code) or not previous<a<=b:fail("Intervalo de país inválido.")
                packed.extend(_GEO_REC.pack(a,b,code))
                previous=b
    except (ValueError,EOFError,OSError,zlib.error):fail("Base de países inválida.")
    if len(packed)<100000*_GEO_REC.size or previous<0xd0000000:fail("Base de países incompleta.")
    return bytes(packed)

def country_find(index,addr):
    ip=int(ipaddress.IPv4Address(addr))
    start,end=0,len(index)//_GEO_REC.size
    while start<end:
        mid=(start+end)//2
        a,b,code=_GEO_REC.unpack_from(index,mid*_GEO_REC.size)
        if ip<a:end=mid
        elif ip>b:start=mid+1
        else:
            if code not in (b"ZZ",b"XX") and re.fullmatch(b"[A-Z]{2}",code):return code.decode()
            return None
    return None

def country_cache(root,addr,port,*,retry=False):
    month=dt.date.today().strftime("%Y-%m")
    path=root/"country-lite-v4.bin"
    saved=b""
    try:
        saved=regular(path,16_000_000)
        if len(saved)<1000008 or (len(saved)-8)%10 or not re.fullmatch(rb"[0-9]{4}-[0-9]{2}\n",saved[:8]):saved=b""
    except (Problem,OSError):pass
    note=""
    fresh=saved[:7]==month.encode()
    if not fresh and ONLINE_COUNTRY and type(port)==int and 1024<=port<=65535:
        if retry or time.monotonic()>=_GEO_RETRY.get(path,0):
            _GEO_RETRY[path]=time.monotonic()+300
            try:
                with tempfile.TemporaryDirectory(dir=root,prefix=".dbip-") as tmp:
                    target=Path(tmp)/"download.gz"
                    # O download é uma base pública de ~4,5 MB. Através do
                    # Arti/Tor ele levou ~31 s nos testes: 25 s de max-time e
                    # 27 s de timeout sempre falhavam e deixavam o painel sem
                    # bandeira/país até a próxima tentativa (antes 1 hora).
                    run([tool("curl") or fail("curl ausente."),"-q","--noproxy","","--proxy",f"socks5h://127.0.0.1:{port}",
                         "--proto","=https","--connect-timeout","10","--max-time","90","--max-filesize","16000000",
                         "--silent","--show-error","--fail","--output",target,
                         f"https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz"],95)
                    candidate=country_index(regular(target,16_000_000))
                    if not country_find(candidate,addr):fail("IP ausente na atualização.")
                    data=month.encode()+b"\n"+candidate
                    atomic(path,data)
                    saved=data
                    fresh=True
            except (OSError,Problem,ValueError):note="Atualização DB-IP indisponível."
        else:note="Nova tentativa de atualização em alguns minutos."
    if saved:
        code=country_find(saved[8:],addr)
        if code:return dict(ip=addr,country=code,source="DB-IP Lite · "+saved[:7].decode(),dbip=True),note
    return None,note or "Sem correspondência local."

def identify_country(root,port,addr,*,retry=False):
    try:
        local=exit_country(addr,details=True)
        if local and local[1]=="country":return dict(ip=addr,country=local[0],source="GeoIP local"),""
        data,note=country_cache(root,addr,port,retry=retry)
        if data:return data,note
        if local:return dict(ip=addr,country=local[0],source="GeoIP local",registered=True),note
        if not ONLINE_COUNTRY:return None,"Sem correspondência local. Consultas online desativadas."
        online=country_sample(port,addr)
        if online and online["ip"]!=addr:
            return None,(note+" " if note else "")+"Consulta country.is observou outra saída; país do IP testado indisponível."
        return online,note+(" Consulta country.is sem resultado." if not online else "")
    except (OSError,Problem,ValueError,TypeError,OverflowError):return None,"Falha ao consultar a base de países."

def provider_timings(port,providers):
    # Optional manual HTTPS DNS probes using the private SOCKS transport.
    import base64,concurrent.futures
    if type(port)!=int or not 1024<=port<=65535:return {}
    query=struct.pack("!HHHHHH",0,256,1,0,0,0)+b"\x07example\x03org\0\0\x01\0\x01"
    encoded=base64.urlsafe_b64encode(query).decode().rstrip("=")
    def probe(key):
        _,ip,host,_=DNS_PROVIDERS[key]
        path="/p0" if key=="controld" else "/dns-query"
        try:
            start=time.monotonic()
            r=subprocess.run([tool("curl") or fail("curl ausente."),"-q","--noproxy","","--proxy",f"socks5://127.0.0.1:{port}",
                "--resolve",host+":443:"+ip,"--proto","=https","--connect-timeout","5","--max-time","10","--max-filesize","4096",
                "--fail","--silent","-H","Accept: application/dns-message",f"https://{host}{path}?dns={encoded}"],
                timeout=11,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=clean_env())
            if r.returncode or not len(query)<len(r.stdout)<=4096 or r.stdout[12:len(query)]!=query[12:]:return None
            ident,flags,qd,an,_,_=struct.unpack("!HHHHHH",r.stdout[:12])
            if ident or flags&0x820f!=0x8000 or qd!=1 or not an:return None
            return round((time.monotonic()-start)*1000)
        except (OSError,Problem,subprocess.TimeoutExpired):return None
    keys=[k for k in DNS_PROVIDERS if k in providers]
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        return dict(zip(keys,pool.map(probe,keys)))


ONLINE_COUNTRY=True
def country_sample(port,addr=None):
    # No direct requests, no lookup containing another circuit's IP.
    if addr and (local:=exit_country(addr,details=True)):
        code,field=local
        return dict(ip=addr,country=code,source="GeoIP local",registered=field=="registered_country")
    try:
        if not ONLINE_COUNTRY or type(port)!=int or not 1024<=port<=65535:return None
        curl=tool("curl")
        if not curl:return None
        r=run([curl,"-q","--noproxy","","--proxy",f"socks5h://127.0.0.1:{port}",
               "--proto","=https","--connect-timeout","6","--max-time","10","--max-filesize","4096",
               "--fail","--silent","--show-error","https://api.country.is/"],12)
        obj=json.loads(r.stdout)
        if not isinstance(obj,dict) or not isinstance(obj.get("ip"),str):return None
        ip=ipaddress.ip_address(obj["ip"])
        code=obj.get("country")
        if ip.is_global and isinstance(code,str) and re.fullmatch("[A-Z]{2}",code) and code not in ("XX","ZZ"):
            return dict(ip=str(ip),country=code,source="country.is")
    except (Problem,TypeError,ValueError,OSError):pass
    return None

def verify_proxy(port,*,psiphon=False,firefox=False):
    """Test the temporary transport before NetworkManager changes any route."""
    curl=tool("curl")
    if not curl:fail("curl é necessário para verificar a saída.")
    result=run([curl,"-q","--noproxy","","--proxy",f"socks5h://127.0.0.1:{port}",
                "--max-time","60","--connect-timeout","15","--proto","=https","--fail",
                "--silent","--show-error","https://check.torproject.org/api/ip"],65)
    value=read_json(result.stdout)
    if psiphon or firefox:return exit_ip(value)
    if not isinstance(value,dict) or value.get("IsTor") is not True:fail("Saída Tor não confirmada.")
    try:addr=str(ipaddress.ip_address(value.get("IP")))
    except (ValueError,TypeError):fail("IP de saída inválido.")
    return "Tor confirmado ("+addr+")"

# Transparent trial: NM owns temporary routes; no file capabilities or sudo.
# A separate rootless pasta network is used only for the temporary proxy pair.
import signal
import uuid

TUN_ACTIONS=("tun-start","tun-stop","tun-test")

TUN_PROBES={4:("1.1.1.1","208.67.222.222"),6:("2606:4700:4700::1111","8000::1")}
TUN_DNS="198.18.0.53"
TUN_PREFIX="pm-tun-"
# Firefox VPN (Arman VPN upstream) is the relay of the transparent tunnel: its
# core is the anchor container of the pasta namespace, and its SOCKS5
# (127.0.0.1:10810, with login) is never published on the host.
FX_SCOPE="guardvpn-fx";FX_KEY="firefoxvpn"
FX_DASHBOARD_PORT=10820;FX_API_TIMEOUT=4;FX_BACKUP_LIMIT=4_000_000
FX_OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def fx_proxy_auth(root):
    p=Path(root)/"firefox-vpn"/"data"/"config.json"
    if not p.is_file() or p.is_symlink():return None
    try:
        c=read_json(regular(p,256000).decode());pr=c.get("proxy")
    except (OSError,Problem,ValueError,TypeError,AttributeError):return None
    if not isinstance(pr,dict):return None
    u,pw=pr.get("username"),pr.get("password")
    return (u,pw) if isinstance(u,str) and isinstance(pw,str) else None
IFACE_RE=re.compile(r"[A-Za-z0-9_.:-]{1,15}\Z")
ACTIVE_TYPES={"802-11-wireless","802-3-ethernet","wifi","ethernet","gsm","cdma","loopback","bridge","bond","vlan"}
def tunnel_user(relay,key):
    # All three members map the host user to the same in-container ID.
    # Config files remain private (0600) and readable by each process.
    uid="1000" if relay in ("arti","psiphon") else "100"
    args=[f"--userns=keep-id:uid={uid},gid={uid}",f"--user={uid}:{uid}"]
    if key in ("arti","psiphon"):args.append("--env=HOME=/data")
    return args

def tunnel_boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
def proc_identity(pid):
    try:
        d=Path("/proc")/str(int(pid))
        if d.stat().st_uid!=os.getuid():return None
        s=(d/"stat").read_text().rsplit(")",1)[1].split()
        return {"pid":int(pid),"start":s[19],"boot":tunnel_boot()} if s[0]!="Z" else None
    except (OSError,ValueError,IndexError,TypeError):return None

def terminate_tun(identity,device):
    if not hasattr(os,"pidfd_open") or not hasattr(signal,"pidfd_send_signal"):
        fail("pidfd indisponível. Processo preservado.")
    pid=identity["pid"]
    try:
        fd=os.pidfd_open(pid)
        try:
            if proc_identity(pid)!=identity:return
            argv=(Path("/proc")/str(pid)/"cmdline").read_bytes().split(b"\0")
            if Path(os.fsdecode(argv[0])).name!="tun2proxy-bin" or argv[1:3]!=[b"--tun",device.encode()]:
                fail("Processo não corresponde à interface do túnel.")
            poll=select.poll();poll.register(fd,select.POLLIN)
            for sig in (signal.SIGTERM,signal.SIGKILL):
                signal.pidfd_send_signal(fd,sig)
                if poll.poll(2500):return
            fail("Tun2proxy não encerrou.")
        finally:os.close(fd)
    except ProcessLookupError:return

def route_device(family,target,iface=None,required=True):
    cmd=[tool("ip") or fail("ip indisponível."),"-j",f"-{family}","route","get",target]
    if iface:cmd+=["oif",iface]
    r=run(cmd,5,False)
    if r.returncode:
        if required:fail("Rota IPv"+str(family)+" indisponível: "+r.stderr.strip()[:200])
        return None
    rows=read_json(r.stdout)
    if not isinstance(rows,list) or len(rows)!=1 or not isinstance(rows[0],dict):fail("Resposta de rota inválida.")
    row=rows[0];dev=row.get("dev")
    if not isinstance(dev,str) or not IFACE_RE.fullmatch(dev) or row.get("type") in ("unreachable","blackhole","prohibit"):fail("Interface de saída inválida.")
    if iface and dev!=iface:fail("Rota vinculada à interface física diverge.")
    return {"dev":dev,"gateway":row.get("gateway",""),"source":row.get("prefsrc",row.get("src",""))}

@functools.lru_cache(maxsize=12)
def binary_help(path,stamp):
    return run([path,"--help"],5,False)

def cached_help(name):
    path=tool(name)
    if not path:fail("Ausente: "+name)
    try:st=os.stat(path)
    except OSError:return run([path,"--help"],5,False)
    return binary_help(path,(st.st_ino,st.st_size,st.st_mtime_ns))

def obfs4_bridges(raw):
    import base64
    if not isinstance(raw,str) or len(raw)>4096:fail("Lista de pontes inválida.")
    lines=[]
    for line in raw.splitlines():
        if not line.strip():continue
        parts=line.split()
        if parts[0].lower()=="bridge":parts=parts[1:]
        if len(parts)!=5 or parts[0]!="obfs4":fail("Cole a linha obfs4 completa da ponte.")
        _,address,ident,cert,mode=parts
        try:
            host,port=address.rsplit(":",1)
            if "%" in host:raise ValueError
            ip=ipaddress.ip_address(host[1:-1] if host.startswith("[") and host.endswith("]") else host)
            if not ip.is_global or ip.is_multicast or not re.fullmatch("[0-9]{1,5}",port) or not 1<=int(port)<=65535:raise ValueError
        except ValueError:fail("A ponte precisa de um IP público e porta válida.")
        if not re.fullmatch("[0-9a-fA-F]{40}",ident) or not re.fullmatch(r"cert=[A-Za-z0-9+/]{70}={0,2}",cert) or mode not in ("iat-mode=0","iat-mode=1","iat-mode=2"):
            fail("Confira a identidade, o certificado e o iat-mode da ponte obfs4.")
        token=cert[5:].rstrip("=")
        if base64.b64encode(base64.b64decode(token+"==")).decode().rstrip("=")!=token:fail("Certificado obfs4 inválido.")
        addr=str(ip) if ip.version==4 else "["+str(ip)+"]"
        entry=f"Bridge obfs4 {addr}:{int(port)} {ident.upper()} cert={token} {mode}"
        if entry not in lines:lines.append(entry)
    if not 1<=len(lines)<=5:fail("Informe de uma a cinco pontes obfs4.")
    return lines

def arti_transport_config(original,bridges):
    lines=obfs4_bridges("\n".join(bridges))
    extra='\n[bridges]\nenabled = true\nbridges = '+json.dumps(lines)+'\n'
    extra+='\n[[bridges.transports]]\nprotocols = ["obfs4"]\npath = "/usr/bin/lyrebird"\nrun_on_startup = false\n'
    tomllib.loads(original+extra)
    return original+extra

class FilterBypass(Problem):pass

class TransparentTunnel:
    def __init__(self,manager):
        self.m=manager;self.root=manager.root;self.path=self.root/"transparent-tunnel.json"
        self.proc=None
    def nm(self,*args,check=True,timeout=20):
        nm=tool("nmcli")
        if not nm:fail("NetworkManager/nmcli indisponível.")
        return run([nm,"--wait","12",*args],timeout,check)
    def load(self):
        if not self.path.exists() and not self.path.is_symlink():return None
        j=read_json(regular(self.path,64000).decode())
        if not isinstance(j,dict) or j.get("owner")!=self.m.owner or j.get("schema")!=1:fail("Registro de TUN inválido.")
        try:
            u=str(uuid.UUID(j["uuid"]))
        except (KeyError,TypeError,ValueError,AttributeError):fail("UUID de recuperação inválido.")
        if u!=j["uuid"] or j.get("dev")!="pmt"+u[:8] or j.get("scope") not in TUN_STACKS or j.get("phase") not in ("preparing","active","recover"):
            fail("Registro de TUN inconsistente.")
        if "metrics_port" in j and (type(j["metrics_port"])!=int or not 1024<=j["metrics_port"]<=65535):fail("Porta de métricas inválida.")
        if "filter_port" in j and (type(j["filter_port"])!=int or not 1024<=j["filter_port"]<=65535):fail("Porta do Blocky inválida.")
        if "api_port" in j and (type(j["api_port"])!=int or not 1024<=j["api_port"]<=65535):fail("Porta da API do Firefox VPN inválida.")
        if type(j.get("port"))!=int or not 1024<=j["port"]<=65535:fail("Porta de recuperação inválida.")
        return j
    def save(self,j):atomic_json(self.path,j)
    def name(self,j,key):return "pm-"+self.m.owner+"-tun-"+j["uuid"][:8]+"-"+key
    def work(self,j):return self.root/("tun-work-"+j["uuid"])
    def guard_path(self,j):return self.root/("tun-guard-"+j["uuid"]+".json")
    def record_incident(self,j,reason):
        # stop() removes the work directory. Keep a small private diagnostic
        # before recovery so an unexpected tun2proxy exit can be investigated.
        detail=""
        try:detail=regular(self.work(j)/"tun2proxy.log",1_000_000).decode(errors="replace")[-4000:]
        except (OSError,Problem):pass
        atomic_json(self.root/"tunnel-incident.json",{
            "time":dt.datetime.now().isoformat(timespec="seconds"),
            "scope":j["scope"],"reason":reason[:500],"tun2proxy_log":detail,
        })
    def start_guard(self,j):
        proc=subprocess.Popen(self_command("--tunnel-guard",j["uuid"]),
                             env=clean_env(),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        for _ in range(50):
            if proc.poll() is not None:break
            path=self.guard_path(j)
            if path.exists():
                ident=read_json(regular(path,1000).decode())
                if ident and ident==proc_identity(proc.pid):j["guard"]=ident;self.save(j);return
            time.sleep(.1)
        fail("Monitor independente não confirmou inicialização; nenhuma rota foi alterada.")
    def label(self,j):return "io.priv-manager.tunnel="+j["uuid"]
    def installed(self,scope):
        if scope not in TUN_CLIENTS:return False
        return all((r:=self.m.records.get(instance(scope,k))) and not r.get("incomplete") and digest(r.get("image_id")) for k in SCOPES[scope])
    def arti_bridges_path(self):return self.root/"arti-bridges.txt"
    def arti_bridges(self):
        path=self.arti_bridges_path()
        if not path.exists() and not path.is_symlink():return None
        if path.lstat().st_mode&0o077:fail("Arquivo de pontes Arti deve ser privado (0600).")
        return obfs4_bridges(regular(path,4096).decode("utf-8"))
    def save_arti_bridges(self,lines):
        path=self.arti_bridges_path()
        if path.is_symlink() or (path.exists() and not path.is_file()):fail("Arquivo de pontes Arti inválido.")
        atomic(path,"\n".join(obfs4_bridges("\n".join(lines)))+"\n")
    # ----- Firefox VPN: conta/backup (modo gerenciamento) e âncora do túnel -----
    def fx_dir(self):return private_dir(private_dir(self.root/"firefox-vpn"))
    def fx_data(self):return private_dir(self.fx_dir()/"data")
    def fx_account_name(self):return "pm-"+self.m.owner+"-fx-account"
    def fx_account_file(self):return self.fx_dir()/"account.json"
    def fx_image(self):
        row=self.m.records.get(instance(FX_SCOPE,FX_KEY))
        if not row or row.get("incomplete") or not digest(row.get("image_id")):fail("Instale o perfil GuardVPN · Firefox VPN antes de gerenciar a conta.")
        if not self.m.rt.inspect("image",row["image_id"]):fail("Imagem do Firefox VPN ausente. Reinstale o perfil GuardVPN · Firefox VPN.")
        return row["image_id"]
    def fx_run_args(self,name,image,port,net=None,tunnel=None):
        # The image runs as root inside the rootless userns (host uid owns the
        # volume). Its SOCKS5 on 10810 is never published on the host; only the
        # dashboard/API port and, inside the tunnel, the sing-box/Blocky ports are.
        a=["run","--detach","--pull=never","--name",name,
           "--label","io.priv-manager.owner="+self.m.owner,"--label","io.priv-manager.fx="+self.m.owner,
           "--cap-drop=ALL","--security-opt=no-new-privileges","--image-volume=ignore","--pid=private","--ipc=private","--pids-limit=256","--memory=768m","--cpus=2"]
        if net:a+=["--network",net]
        if tunnel is not None:a+=["--label",self.label(tunnel)]
        a+=["--volume",safe_path(self.fx_data())+":/var/lib/arman-vpn:rw,Z","--publish",f"127.0.0.1:{port}:{FX_DASHBOARD_PORT}/tcp"]
        if tunnel is not None:
            for host,inner in ((tunnel["port"],1080),(tunnel["filter_port"],5353),(tunnel["metrics_port"],4000)):
                a+=["--publish",f"127.0.0.1:{host}:{inner}/tcp"]
        return [*a,image]
    def fx_account(self):
        p=self.m.rt.inspect("container",self.fx_account_name())
        if not p:return None
        labels=(p.get("Config") or {}).get("Labels") or {}
        if labels.get("io.priv-manager.owner")!=self.m.owner or labels.get("io.priv-manager.fx")!=self.m.owner:
            fail("Contêiner de conta do Firefox VPN não pertence a este perfil.")
        return p
    def fx_account_running(self):
        try:
            p=self.fx_account()
            return bool(p and (p.get("State") or {}).get("Running"))
        except Problem:return False
    def fx_account_port(self):
        p=self.fx_account_file()
        if not p.exists():return None
        try:j=read_json(regular(p,2000).decode())
        except (OSError,Problem,ValueError):return None
        port=j.get("port") if isinstance(j,dict) else None
        return port if type(port)==int and 1024<=port<=65535 else None
    def fx_token(self):
        p=self.fx_data()/"local-api.token"
        if not p.is_file() or p.is_symlink():fail("Token local do Firefox VPN ainda não está disponível.")
        return regular(p,4096).decode().strip()
    def fx_api(self,port,path,method="GET",body=None,timeout=FX_API_TIMEOUT):
        tok=self.fx_token()
        data=None if body is None else json.dumps(body).encode()
        headers={"X-Local-Token":tok,"Accept":"application/json"}
        if data is not None:headers["Content-Type"]="application/json"
        req=urllib.request.Request("http://127.0.0.1:"+str(int(port))+path,data=data,headers=headers,method=method)
        try:
            with FX_OPENER.open(req,timeout=timeout) as r:raw=r.read(FX_BACKUP_LIMIT+1)
        except urllib.error.HTTPError as e:
            detail=""
            with contextlib.suppress(Exception):detail=e.read(4000).decode(errors="replace")
            msg=""
            with contextlib.suppress(Exception):
                j=read_json(detail)
                if isinstance(j,dict):msg=str(j.get("message") or j.get("error") or "")
            fail("Firefox VPN recusou a solicitação (HTTP "+str(e.code)+("): "+msg[:300] if msg else ")."))
        except (urllib.error.URLError,OSError,ValueError) as e:fail("Firefox VPN indisponível: "+str(getattr(e,"reason",e))[:200])
        if len(raw)>FX_BACKUP_LIMIT:fail("Resposta do Firefox VPN demasiado grande.")
        try:return read_json(raw.decode())
        except (UnicodeError,ValueError) as e:fail("Resposta inválida do Firefox VPN: "+str(e)[:120])
    def fx_download(self,port,path,limit=3_000_000):
        tok=self.fx_token()
        req=urllib.request.Request("http://127.0.0.1:"+str(int(port))+path,headers={"X-Local-Token":tok})
        try:
            with FX_OPENER.open(req,timeout=30) as r:raw=r.read(limit+1)
        except (urllib.error.HTTPError,urllib.error.URLError,OSError) as e:fail("Firefox VPN indisponível para exportar o backup: "+str(e)[:160])
        if not raw or len(raw)>limit:fail("Backup do Firefox VPN inválido ou demasiado grande.")
        return base64.b64encode(raw).decode()
    def fx_wait_api(self,port,timeout=35):
        end=time.monotonic()+timeout;err="sem resposta"
        while time.monotonic()<end:
            try:
                st=self.fx_api(port,"/api/status")
                if isinstance(st,dict) and isinstance(st.get("state"),dict):return st
            except Problem as e:err=str(e)
            time.sleep(.4)
        fail("O core do Firefox VPN não respondeu a tempo: "+err[:200])
    def check_fx(self,j):
        port=j.get("api_port")
        if type(port)!=int:fail("Sessão do Firefox VPN sem porta de API.")
        try:st=self.fx_api(port,"/api/status")
        except Problem as e:fail("Firefox VPN não respondeu: "+str(e))
        state=st.get("state") if isinstance(st,dict) else None
        if not isinstance(state,dict):fail("Estado do Firefox VPN inválido.")
        total=(st.get("accounts") or {}).get("total") if isinstance(st.get("accounts"),dict) else 0
        if type(total)!=int or total<1:fail("Firefox VPN sem conta. Abra “Conta…” no perfil e adicione ou importe um backup antes de conectar.")
        if state.get("phase")!="running":fail("Firefox VPN: "+str(state.get("message") or state.get("phase") or "inicializando"))
        return st
    def fx_account_report(self):
        out={"installed":False,"running":False,"port":None,"accounts":None,"phase":"","state_message":"","error":""}
        row=self.m.records.get(instance(FX_SCOPE,FX_KEY))
        if not row or row.get("incomplete") or not digest(row.get("image_id")):return out
        out["installed"]=True
        try:
            p=self.fx_account()
            if not p:return out
            out["running"]=bool((p.get("State") or {}).get("Running"))
            if not out["running"]:return out
            port=self.fx_account_port()
            if not port:out["error"]="Gerenciamento sem porta registrada. Pare e inicie novamente.";return out
            out["port"]=port
            st=self.fx_api(port,"/api/status")
            state=st.get("state") if isinstance(st,dict) else {}
            out["phase"]=str((state or {}).get("phase",""))
            out["state_message"]=str((state or {}).get("message",""))[:200]
            acc=st.get("accounts") if isinstance(st,dict) else None
            out["accounts"]=int(acc.get("total",0)) if isinstance(acc,dict) and type(acc.get("total"))==int else 0
        except (Problem,OSError,ValueError,KeyError,TypeError,AttributeError) as e:out["error"]=str(e)[:200]
        return out
    def fx_account_stop(self,quiet=False):
        # Quiet suppresses the success message, never an ownership failure.
        p=self.fx_account()
        if p:
            self.m.rt.pm("rm","--force",as_id(p["Id"]),timeout=30)
        f=self.fx_account_file()
        if f.exists() or f.is_symlink():
            if f.is_symlink() or not f.is_file():fail("Registro de conta do Firefox VPN inválido.")
            f.unlink()
        if quiet:return ""
        return "Gerenciamento de conta encerrado. O volume com contas e configurações foi preservado."
    def fx_account_start(self):
        if self.load():fail("Desconecte o túnel antes de gerenciar a conta do Firefox VPN.")
        image=self.fx_image()
        self.fx_account_stop(quiet=True)
        with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
        name=self.fx_account_name()
        self.fx_data()
        self.m.rt.pm(*self.fx_run_args(name,image,port),timeout=120)
        p=self.fx_account()
        if not p or not (p.get("State") or {}).get("Running"):fail("O serviço de conta do Firefox VPN não iniciou.")
        try:
            atomic_json(self.fx_account_file(),{"port":port,"container":as_id(p["Id"])})
            self.fx_wait_api(port,40)
        except (Problem,OSError):
            with contextlib.suppress(Problem):self.fx_account_stop(quiet=True)
            raise
        return dict(ok=True,message="Gerenciamento de conta iniciado. Abra o painel para entrar, ou importe um backup salvo pelo aplicativo.",**self.fx_account_report())
    def fx_ensure_account(self):
        # Management mode is started on demand and never touches host routes;
        # the tunnel start stops it automatically before becoming the anchor.
        if self.load():fail("Desconecte o túnel antes de usar a conta do Firefox VPN.")
        if not self.fx_account_running():self.fx_account_start()
        port=self.fx_account_port()
        if not port:fail("Gerenciamento de conta sem porta registrada. Feche e abra novamente.")
        return port
    def fx_account_panel(self):
        port=self.fx_ensure_account()
        out=self.fx_api(port,"/api/session/link",method="POST",body={})
        path=out.get("path") if isinstance(out,dict) else None
        if not isinstance(path,str) or not path.startswith("/app/login/"):fail("Link do painel indisponível.")
        return dict(ok=True,url="http://127.0.0.1:"+str(port)+path,expires_in=int(out.get("expires_in") or 0))
    def fx_account_import(self,data):
        if not isinstance(data,str) or not re.fullmatch(r"[A-Za-z0-9+/=\s]{16,}",data):fail("Selecione o arquivo .zip salvo pelo app do Firefox VPN.")
        if len(data)>FX_BACKUP_LIMIT:fail("Backup demasiado grande (máximo 3 MB).")
        port=self.fx_ensure_account()
        info=self.fx_api(port,"/api/backup/inspect",method="POST",body={"data":data},timeout=30)
        accounts=info.get("accounts") if isinstance(info,dict) else None
        if not isinstance(accounts,list) or not accounts:fail("O arquivo não contém contas do Firefox VPN.")
        if len(accounts)>50:fail("Backup com contas demais para um único arquivo.")
        out=self.fx_api(port,"/api/backup/import",method="POST",body={"data":data},timeout=60)
        if not isinstance(out,dict):fail("Resposta inválida ao importar o backup.")
        rep=self.fx_account_report()
        return dict(rep,ok=True,added=out.get("added"),updated=out.get("updated"),message="Backup importado. "+str(rep.get("accounts") or 0)+" conta(s) pronta(s).")
    def fx_account_export(self):
        port=self.fx_ensure_account()
        data=self.fx_download(port,"/api/backup")
        name="Firefox-VPN-backup-"+dt.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")+".zip"
        return dict(ok=True,name=name,data=data)
    def launch_fx(self,j,net):
        key=FX_KEY;row=self.m.records[instance(FX_SCOPE,key)]
        if self.owned(j,key):fail("Contêiner da âncora do Firefox VPN já existe.")
        self.fx_account_stop(quiet=True)
        self.m.rt.pm(*self.fx_run_args(self.name(j,key),row["image_id"],j["api_port"],net=net,tunnel=j),timeout=120)
        p=self.owned(j,key)
        if not p or not (p.get("State") or {}).get("Running"):fail("O core do Firefox VPN não iniciou.")
        return as_id(p["Id"])
    def egress(self):
        rows=self.nm("-t","-f","TYPE,DEVICE","connection","show","--active").stdout.splitlines()
        active={}
        for v in rows:
            if ":" not in v:fail("Inventário de conexões ilegível.")
            typ,dev=v.split(":",1)
            if typ not in ACTIVE_TYPES:fail("Conexão concorrente/virtual ativa: "+typ+". Desconecte outras VPNs.")
            if IFACE_RE.fullmatch(dev):active[dev]=typ
        out={}
        for family in (4,6):
            r=route_device(family,TUN_PROBES[family][0],required=family==4)
            if r:
                if r["dev"] not in active or active[r["dev"]]=="loopback":fail("Saída não pertence a uma conexão física reconhecida pelo NM.")
                out[str(family)]=r
        return out
    def preflight(self,session=None,cap=None):
        if MAC:fail("TUN exclusivo do Linux.")
        if cap is None:self.m.rt.require()
        elif not cap.get("rootless") or cap.get("cgroups")!="v2":fail("Podman rootless com cgroups v2 necessário.")
        missing=[n for n in ("nmcli","ip","pasta","tun2proxy-bin","curl","getent") if not tool(n)]
        if missing:fail("Checklist pendente: "+", ".join(missing)+".")
        if not hasattr(os,"pidfd_open") or not hasattr(signal,"pidfd_send_signal"):fail("A recuperação segura do TUN requer pidfd.")
        if not Path("/dev/net/tun").is_char_device():fail("/dev/net/tun indisponível.")
        if not os.access("/dev/net/tun",os.R_OK|os.W_OK):fail("Sem acesso ao dispositivo TUN.")
        p=self.nm("-t","-f","PERMISSION,VALUE","general","permissions")
        perms=dict(x.rsplit(":",1) for x in p.stdout.splitlines() if ":" in x)
        for k in ("network-control","settings.modify.own","settings.modify.system"):
            if perms.get("org.freedesktop.NetworkManager."+k)!="yes":fail("NetworkManager não autorizou "+k+" sem autenticação. Não serão solicitados privilégios pelo painel.")
        if cap is not None and "network" in cap:host=cap["network"]
        else:
            info=read_json(self.m.rt.pm("info","--format","json",timeout=15).stdout)
            host=info.get("host") or info.get("Host") or {}
        if host.get("rootlessNetworkCmd")!="pasta" or host.get("networkBackend")!="netavark":fail("Este perfil requer Netavark/Pasta rootless.")
        helptext=cached_help("pasta")
        if not all(x in helptext.stdout+helptext.stderr for x in ("--outbound-if4","--outbound-if6","--ipv4-only")):fail("Pasta sem opções de saída exigidas.")
        h=cached_help("tun2proxy-bin")
        if not all(x in h.stdout+h.stderr for x in ("--tun","--proxy","--dns","--dns-addr","--ipv6-enabled","--verbosity","--exit-on-fatal-error")):fail("Versão de Tun2proxy incompatível.")
        # Refuse explicit managed session proxy; avoid changing two independent layers.
        s=self.m.session_proxy.report() if session is None else session
        if s.get("managed"):fail("Restaure o proxy GNOME antes de ativar o modo transparente.")
        if s.get("available") and s.get("mode") not in ("'none'",None):fail("Desative o proxy GNOME externo antes de ativar o modo transparente.")
        # Do not overwrite a route used by another application or VPN.
        for family,pools in ((4,("192.0.2.0/30","198.18.0.0/15")),(6,("fd7b:706d:7475::/126",))):
            rows=read_json(run([tool("ip"),"-j",f"-{family}","route","show","table","all"],8).stdout)
            for row in rows:
                dest=row.get("dst","default")
                if dest=="default":continue
                try:net=ipaddress.ip_network(dest,strict=False)
                except ValueError:continue
                if net.prefixlen>1 and any(net.overlaps(ipaddress.ip_network(pool)) for pool in pools):fail("Prefixo reservado da TUN já utilizado: "+dest)
        return self.egress()
    def report(self,session=None,cap=None):
        r={"active":False,"managed":False,"ready":False,"egress":{},"reason":"","scopes":[s for s in TUN_STACKS if self.installed(s)],
           "tun_device":Path("/dev/net/tun").is_char_device(),"tun2proxy":bool(tool("tun2proxy-bin")),"pasta":bool(tool("pasta")),"nmcli":bool(tool("nmcli")),"ip":bool(tool("ip"))}
        if MAC:return dict(r,reason="GuardVPN requer o TUN do Linux. No macOS estão disponíveis os aplicativos DNS.",tun2proxy_path=None,brew=bool(tool("brew")))
        r["tun2proxy_path"]=tool("tun2proxy-bin")
        r["brew"]=bool(tool("brew") or Path("/home/linuxbrew/.linuxbrew/bin/brew").is_file())
        try:
            last=self.root/"tunnel-last.json"
            if last.exists():r["last"]=read_json(regular(last,4000).decode())
            j=self.load()
            if j:
                r.update(managed=True,active=j["phase"]=="active" and bool(j.get("process")) and proc_identity(j["process"].get("pid"))==j["process"] and bool(j.get("guard")) and proc_identity(j["guard"].get("pid"))==j["guard"],scope=j["scope"],egress=j.get("egress",{}),device=j["dev"],verified=j.get("verified"),phase=j["phase"])
                r["diagnostic"]=j.get("diagnostic","")
                r["transport"]=j.get("transport","direct")
                r["cache_ok"]=bool(j.get("cache_ok") and r["active"])
                r["path_ok"]=bool(j.get("path_ok") and r["active"])
                r["ads_ok"]=bool(j.get("ads_ok") and j.get("filter_ok") and r["active"])
                r["filter_ok"]=bool(j.get("filter_ok") and r["active"])
                # "ready" also describes an already established, locally monitored
                # tunnel; preflight is only meaningful before activation.
                r["ready"]=r["active"]
                r["reason"]="Saída HTTPS verificada no início; não há kill switch." if r["active"] else "Recuperação pendente. Use Recuperar conexão antes de conectar novamente."
                return r
            if r["nmcli"] and r["ip"] and (not r["tun2proxy"] or not r["scopes"]):
                with contextlib.suppress(Problem,OSError,ValueError):r["egress"]=self.egress()
            if not r["scopes"]:r["reason"]="Instale um perfil GuardVPN (Psiphon, Arti ou Firefox VPN) para usar o túnel.";return r
            r["egress"]=self.preflight(session,cap);r["ready"]=True
            r["reason"]="Pré-requisitos detectados. A ativação valida a saída e reverte em caso de falha."
        except (Problem,OSError,ValueError,KeyError,TypeError) as e:r["reason"]=str(e)[:500]
        return r
    def owned(self,j,key):
        p=self.m.rt.inspect("container",self.name(j,key))
        if p:
            labels=(p.get("Config") or {}).get("Labels") or {}
            if labels.get("io.priv-manager.owner")!=self.m.owner or labels.get("io.priv-manager.tunnel")!=j["uuid"]:
                fail("Contêiner de recuperação não pertence a esta sessão.")
            as_id(p["Id"])
        return p
    def profile(self,j):
        uuids=self.nm("-t","-f","UUID","connection","show").stdout.splitlines()
        if j["uuid"] not in uuids:return False
        v=self.nm("-g","connection.id,connection.interface-name,connection.type","connection","show","uuid",j["uuid"]).stdout.splitlines()
        if v!=[TUN_PREFIX+j["uuid"],j["dev"],"tun"]:fail("Perfil de rede diverge do registro de recuperação.")
        return True
    def stop(self):
        j=self.load()
        if not j:return "Nenhum túnel do Priv Manager."
        j["phase"]="recover";self.save(j)
        errors=[]
        # First restore the network, then stop the tunnel and its own containers.
        try:
            if self.profile(j):
                self.nm("connection","delete","uuid",j["uuid"])
                if self.profile(j):fail("NetworkManager não removeu o perfil.")
        except Exception as e:errors.append("Rede: "+str(e))
        if errors:fail("Recuperação pendente: "+"; ".join(errors))
        try:
            p=j.get("process")
            if p and proc_identity(p.get("pid"))==p:
                terminate_tun(p,j["dev"])
            if self.proc:
                try:self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:pass
                self.proc=None
        except (OSError,Problem) as e:errors.append("Tun2proxy: "+str(e))
        # NM can remove the temporary profile before the kernel releases its
        # interface. Give teardown a bounded grace period instead of reporting
        # a spurious recovery failure while the device is already disappearing.
        deadline=time.monotonic()+5
        while Path("/sys/class/net",j["dev"]).exists() and time.monotonic()<deadline:
            time.sleep(.1)
        if Path("/sys/class/net",j["dev"]).exists():errors.append("Interface TUN ainda existe; verifique o NetworkManager.")
        # The two consumers can stop together; keep the network-namespace
        # anchor until both are gone. Routes were restored above.
        def remove_child(key):
            p=self.owned(j,key)
            if p:self.m.rt.pm("rm","--force",as_id(p["Id"]),timeout=25)
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures={key:pool.submit(remove_child,key) for key in ("blocky","sing-box")}
            for key,future in futures.items():
                try:future.result()
                except Exception as e:errors.append(key+": "+str(e))
        for key in (TUN_STACKS[j["scope"]],):
            try:
                if errors:break  # keep the anchor for a later recovery attempt
                remove_child(key)
            except Exception as e:errors.append(key+": "+str(e))
        if errors:fail("Rede restaurada, limpeza pendente: "+"; ".join(errors))
        # Data are exclusively created by this session. Preserve on cleanup error.
        work=self.work(j)
        if work.exists():
            if work.is_symlink():fail("Diretório TUN inesperado.")
            shutil.rmtree(work)
        g=self.guard_path(j)
        if g.exists():g.unlink()
        self.path.unlink()
        return "Túnel encerrado. Perfil temporário removido; conexões originais voltaram a valer."
    def check_psiphon(self,j):
        if j["scope"]!="guardvpn":return
        proc=self.owned(j,"psiphon")
        if not proc or not proc.get("State",{}).get("Running"):fail("Cliente Psiphon parado.")
        notices=self.m.rt.pm("logs","--tail","500",as_id(proc["Id"]),timeout=8,check=False)
        if notices.returncode or not psiphon_connected(notices.stderr+"\n"+notices.stdout):
            fail("O cliente Psiphon ainda não confirmou um túnel ativo.")

    def verify_transport(self,j):
        if j["scope"]==FX_SCOPE:
            self.check_fx(j)
            return verify_proxy(j["port"],firefox=True)
        if j["scope"]!="guardvpn":return verify_proxy(j["port"])
        self.check_psiphon(j)
        return verify_proxy(j["port"],psiphon=True)

    def check_lyrebird(self,j):
        if j.get("transport")!="obfs4":return
        proc=self.owned(j,"arti")
        if proc and proc.get("State",{}).get("Running"):
            output=self.m.rt.pm("top",as_id(proc["Id"]),"comm",timeout=8)
            if any(line.strip()=="lyrebird" for line in output.stdout.splitlines()):return
        fail("Lyrebird não está em execução. Confira a imagem do Arti e a ponte obfs4.")

    def start_pair(self,j,bridges=None):
        if bool(bridges)!=(j.get("transport")=="obfs4"):fail("Transporte inconsistente.")
        scope=j["scope"];key=TUN_STACKS[scope];fx=(key==FX_KEY)
        d=private_dir(self.work(j))
        with socket.socket() as probe,socket.socket() as metrics:
            for sock,field in ((probe,"filter_port"),(metrics,"metrics_port")):
                sock.bind(("127.0.0.1",0))
                j[field]=sock.getsockname()[1]
            j.pop("api_port",None)
            if fx:
                with socket.socket() as api:
                    api.bind(("127.0.0.1",0));j["api_port"]=api.getsockname()[1]
                if len({j["port"],j["filter_port"],j["metrics_port"],j["api_port"]})!=4:fail("Conflito de porta temporária. Tente novamente.")
            elif j["port"] in (j["filter_port"],j["metrics_port"]):fail("Conflito de porta temporária. Tente novamente.")
        self.save(j)
        def write_config(k):
            sub=private_dir(d/k);private_dir(sub/"data")
            c=default_config(scope,k)
            if k=="sing-box":
                c=guard_router(scope,True)
                if fx:
                    # Same login the core expects on its SOCKS5 (127.0.0.1:10810
                    # inside this shared namespace). Only the temporary work copy
                    # carries it; the stored template and policy checks stay clean.
                    auth=fx_proxy_auth(self.root) or fail("Credenciais do proxy do Firefox VPN ausentes no volume.")
                    cfg=json.loads(c)
                    for out in cfg.get("outbounds",[]):
                        if isinstance(out,dict) and out.get("tag")=="egress":out.update(username=auth[0],password=auth[1])
                    c=json.dumps(cfg,indent=2)
            elif k=="blocky":
                i=instance(scope,"blocky")
                c=tun_blocky(self.m.config(i))
                import yaml
                for ref in sorted(block_refs(yaml.safe_load(c)["blocking"])):
                    filename=HAGEZI_NAME if ref==HAGEZI_REF else CACHE_NAME
                    cache=self.m.path(i)/"data"/filename
                    if cache.parent.is_symlink():fail("Cache do Blocky inválido.")
                    atomic(sub/"data"/filename,regular(cache,MAX_HOSTS))
            elif k=="psiphon":
                c=psiphon_config(self.m.config(instance(scope,k)))
            else:
                # The relay is only reachable from the shared private namespace.
                actual=self.m.config(instance(scope,k))
                if actual.strip()!=c.strip():
                    fail("O túnel não pode reproduzir as opções personalizadas de "+k+". Preserve um backup antes de restaurar os padrões.")
                c=c.replace("0.0.0.0:","127.0.0.1:")
            if k=="arti" and bridges:c=arti_transport_config(c,bridges)
            atomic(sub/CATALOG[k]["config"],c)
        if not fx:
            for k in (key,"sing-box","blocky"):write_config(k)
        def launch(k,net,ports):
            row=self.m.records[instance(scope,k)]
            if not self.m.rt.inspect("image",row["image_id"]):fail("Imagem instalada ausente. Reinstale a stack.")
            extra,cmd=self.m.command(k);sub=d/k
            volume=sub/"data"
            # Keep only client state. Never store the session TOML or bridge
            # addresses in this volume. A bridge session keeps ephemeral state.
            if k==key and k in ("arti","psiphon") and not bridges:
                base=private_dir(self.m.path(instance(scope,k)))
                volume=private_dir(private_dir(base/"data")/"tunnel-state")
            args=["run","--detach","--pull=never","--name",self.name(j,k),"--network",net,
                  "--label","io.priv-manager.owner="+self.m.owner,"--label",self.label(j),
                  "--cap-drop=ALL","--security-opt=no-new-privileges","--image-volume=ignore","--pid=private","--ipc=private","--pids-limit=256","--memory=768m","--cpus=2",
                  *tunnel_user(key,k),"--read-only","--tmpfs","/tmp:rw,nosuid,nodev,size=64m",
                  "--volume",safe_path(sub/CATALOG[k]["config"])+(":/app/config.yml" if k=="blocky" else ":/config/"+CATALOG[k]["config"])+":ro,Z",
                  "--volume",safe_path(volume)+(":/app/cache:ro,Z" if k=="blocky" else ":/data:rw,Z"),*ports,*extra,row["image_id"],*cmd]
            if k=="psiphon":
                args[1:1]=["--log-driver=k8s-file","--log-opt=max-size=2mb",*psiphon_bootstrap()]
            if bridges and k=="arti":args.insert(1,"--log-driver=none")
            self.m.rt.pm(*args,timeout=100)
            p=self.owned(j,k)
            if not p or not p.get("State",{}).get("Running"):fail(k+" não iniciou.")
            return as_id(p["Id"])
        net="pasta:--outbound-if4,"+j["egress"]["4"]["dev"]
        if "6" in j["egress"]:net+=",--outbound-if6,"+j["egress"]["6"]["dev"]
        else:net+=",--ipv4-only"
        if fx:
            # The Firefox VPN core is the anchor of the shared pasta namespace:
            # sing-box and Blocky join its network namespace. The core's SOCKS5
            # (127.0.0.1:10810, with login) is never published on the host; only
            # its dashboard/API port is exported to loopback for status checks.
            anchor=self.launch_fx(j,net)
            st=self.fx_wait_api(j["api_port"],35)
            acc=(st.get("accounts") or {}).get("total") if isinstance(st,dict) and isinstance(st.get("accounts"),dict) else 0
            if type(acc)!=int or acc<1:
                fail("Firefox VPN sem conta. Abra “Conta…” no perfil e adicione ou importe um backup antes de conectar.")
            # The SOCKS5 login lives in config.json, now created/read by the core.
            if not fx_proxy_auth(self.root):fail("Credenciais do proxy do Firefox VPN ausentes no volume.")
            write_config("sing-box");write_config("blocky")
            launch("sing-box","container:"+anchor,[])
            launch("blocky","container:"+anchor,[])
        else:
            relay=launch(key,net,["--publish",f"127.0.0.1:{j['port']}:1080/tcp","--publish",f"127.0.0.1:{j['filter_port']}:5353/tcp","--publish",f"127.0.0.1:{j['metrics_port']}:4000/tcp","--dns","127.0.0.1"])
            launch("sing-box","container:"+relay,[])
            launch("blocky","container:"+relay,[])
        # Wait for local list loading independently of relay readiness.
        for trial in range(30 if fx else 15):
            try:guard_canary(j["filter_port"]);break
            except (OSError,Problem) as e:
                for k in (key,"sing-box","blocky"):
                    p=self.owned(j,k)
                    if not p or not (p.get("State") or {}).get("Running"):
                        fail(k+" encerrou durante a inicialização do filtro. Confira a imagem e a configuração do serviço.")
                if trial==(29 if fx else 14):fail("Blocky não respondeu ao teste local. "+str(e))
                time.sleep(1)
        j["filter_ok"]=True
        state=self.m.policy_state(scope)
        if state and not state["advanced"] and state["list"]!="custom" and "doubleclick.net" not in state["allow"].splitlines():
            guard_canary(j["filter_port"],"doubleclick.net")
            j["ads_ok"]=True
        self.save(j)
    def probe_filter(self,j):
        # A TCP connection to tun2proxy alone does not prove forwarding.
        # Require both an increased block counter and no application response.
        j["path_ok"]=False
        try:
            _,before=guard_stats(j["metrics_port"])
            infos=socket.getaddrinfo(GUARD_CANARY,80,socket.AF_INET,socket.SOCK_STREAM)
            if not infos:return
            addr=infos[0][4][0]
            if ipaddress.ip_address(addr) not in ipaddress.ip_network("198.18.0.0/15"):return
            try:
                with socket.create_connection((addr,80),timeout=budget(4)) as sock:
                    sock.sendall(("HEAD / HTTP/1.0\r\nHost: "+GUARD_CANARY+"\r\n\r\n").encode("ascii"))
                    if sock.recv(1):raise FilterBypass("O domínio de controle respondeu pelo túnel. Filtro não confirmado.")
            except (ConnectionResetError,ConnectionRefusedError,BrokenPipeError):pass
            _,after=guard_stats(j["metrics_port"])
            j["path_ok"]=after>before
        except FilterBypass:raise
        except (OSError,KeyError,ValueError,Problem):return
    def current_routes(self,j):
        for family,targets in TUN_PROBES.items():
            for target in targets:
                if route_device(family,target)["dev"]!=j["dev"]:fail("Rota pública IPv"+str(family)+" não passa pela TUN: "+target)
        for family,base in j["egress"].items():
            cur=route_device(int(family),TUN_PROBES[int(family)][0],base["dev"])
            if cur!=base:fail("A saída física mudou. Restaure e ative novamente.")
    def test(self,j,*,startup=False):
        # The diagnostic deadline must never restrict recovery commands.
        with probe_window(time.monotonic()+155):
            for attempt in range(2):
                try:return self._test_once(j,startup=startup)
                except CurlFailure as exc:
                    if not exc.transient:raise
                    if attempt:raise Inconclusive("Serviço externo temporariamente indisponível.") from exc
                except TimeoutError as exc:
                    if attempt:raise Inconclusive("Tempo de resposta esgotado.") from exc
                except Inconclusive:
                    if attempt:raise
                time.sleep(budget(1))

    def diagnose(self,j):
        try:
            try:return self.test(j)
            except Inconclusive as exc:
                # Recheck local invariants independently of the expired budget.
                self.current_routes(j)
                self.check_lyrebird(j)
                self.check_psiphon(j)
                if j["scope"]==FX_SCOPE:self.check_fx(j)
                for name in ("process","guard"):
                    ident=j.get(name)
                    if not ident or proc_identity(ident.get("pid"))!=ident:
                        fail("O túnel ou o monitor encerrou durante o diagnóstico.")
                for k in (TUN_STACKS[j["scope"]],"sing-box","blocky"):
                    if not (self.owned(j,k) or {}).get("State",{}).get("Running"):
                        fail(k+" parou durante o teste.")
                j["diagnostic"]="Teste inconclusivo. "+str(exc)+" Túnel mantido. Repita o teste."
                j.pop("verified",None)
                j["filter_ok"]=j["path_ok"]=j["cache_ok"]=False
                self.save(j)
        except Exception as exc:
            msg=self.stop()
            fail(str(exc)+" · "+msg)
        raise Inconclusive(j["diagnostic"])

    def _test_once(self,j,*,startup=False):
        self.check_lyrebird(j)
        self.check_psiphon(j)
        if j["scope"]==FX_SCOPE:self.check_fx(j)
        self.current_routes(j)
        if j.get("filter_port"):
            guard_canary(j["filter_port"])
            j["filter_ok"]=True
            if j.get("ads_ok"):guard_canary(j["filter_port"],"doubleclick.net")
            dns_test(j["filter_port"],"tcp",35)
        cache="Cache sem medição nesta sessão."
        if not startup and j.get("metrics_port") and j.get("filter_port"):
            j["cache_ok"]=False
            try:
                before,_=guard_stats(j["metrics_port"])
                dns_test(j["filter_port"],"tcp",35)
                after,_=guard_stats(j["metrics_port"])
                if before is None or after is None:fail("Contador de cache ausente.")
                j["cache_ok"]=after>before
                cache=f"Cache Blocky · {before} → {after} acertos." if after>before else "Acerto de cache não confirmado."
            except (Problem,OSError):
                cache="Medição do cache indisponível. A primeira consulta DNS foi confirmada."
        # Check effective system DNS before using an ordinary HTTPS request.
        q=run([tool("getent") or fail("getent indisponível."),"ahostsv4","check.torproject.org"],15)
        addresses={ipaddress.ip_address(line.split()[0]) for line in q.stdout.splitlines() if line.strip()}
        if not addresses or any(x not in ipaddress.ip_network("198.18.0.0/15") for x in addresses):fail("O DNS do sistema não retornou endereços virtuais. Não há garantia de DNS pela TUN.")
        tick=time.monotonic()
        r=run([tool("curl") or fail("curl indisponível."),"-q","--proxy","","--noproxy","*","--ipv4","--max-time","45","--connect-timeout","15","--proto","=https","--fail","--silent","--show-error","https://check.torproject.org/api/ip"],50)
        result=read_json(r.stdout)
        addr=exit_ip(result)
        elapsed=round(1000*(time.monotonic()-tick))
        if j["scope"]=="guardvpn":
            relay_ip=j.get("bootstrap_ip") if startup else self.verify_transport(j)
            if relay_ip!=addr and (not startup or self.verify_transport(j)!=addr):
                raise Inconclusive("O IP da TUN diverge do IP observado pelo Psiphon.")
            proof="Psiphon · saída correspondente"
        elif j["scope"]==FX_SCOPE:
            relay_ip=j.get("bootstrap_ip") if startup else self.verify_transport(j)
            if relay_ip!=addr and (not startup or self.verify_transport(j)!=addr):
                raise Inconclusive("O IP da TUN diverge do IP observado pelo Firefox VPN.")
            proof="Firefox VPN · saída correspondente"
        else:
            if result.get("IsTor") is not True:fail("Teste HTTPS sem proxy explícito não confirmou Tor.")
            proof="Tor confirmado"
        if j.get("metrics_port"):self.probe_filter(j)
        j.pop("diagnostic",None)
        j["verified"]={"ip":addr,"time":dt.datetime.now().isoformat(timespec="seconds")}
        j["verified"].update(https_ms=elapsed,protocol="TUN")
        # Resolve o país do IP efetivamente testado. Usa o banco DB-IP local
        # (baixado pelo túnel quando ausente/desatualizado). No teste manual,
        # força uma nova tentativa caso o download anterior tenha falhado.
        j["verified"]["geo"],j["verified"]["geo_note"]=identify_country(
            self.root,j.get("port"),addr,retry=not startup
        )
        if j.get("phase")=="active" and j.get("port"):
            try:
                policy=self.m.policy_state(j["scope"])
                if policy and not policy.get("advanced"):
                    j["verified"]["doh_ms"]=provider_timings(j["port"],policy.get("providers",[]))
            except (Problem,OSError,ValueError,RuntimeError,TypeError,KeyError):pass
        self.save(j)
        return "HTTPS sem --proxy: "+proof+" ("+addr+"). DNS virtual e rotas IPv4/IPv6 verificados (amostragem). "+cache
    def bootstrap(self,j,scope,deadline):
        for attempt in range(24):
            stage="Blocky e DNS criptografado"
            try:
                if scope=="guardvpn":
                    stage="Inicialização do Psiphon"
                    self.check_psiphon(j)
                    stage="Blocky e DNS criptografado"
                elif scope==FX_SCOPE:
                    stage="Inicialização do Firefox VPN"
                    self.check_fx(j)
                    stage="Blocky e DNS criptografado"
                if j.get("filter_port"):dns_test(j["filter_port"],"tcp",35)
                stage="transporte interno e saída HTTPS"
                return self.verify_transport(j)
            except (Problem,OSError) as e:
                if isinstance(e,CurlFailure) and not e.transient:raise
                error=stage+" · "+str(e)
                if attempt==23 or time.monotonic()>=deadline:
                    fail("A saída do túnel não foi confirmada durante a inicialização. "+error)
                if j.get("filter_port"):
                    for k in (TUN_STACKS[scope],"sing-box","blocky"):
                        if not (self.owned(j,k) or {}).get("State",{}).get("Running"):
                            fail(k+" encerrou durante a inicialização. "+error)
                time.sleep(budget(min(8,2+attempt)))

    def start(self,scope,egress,bridges=None):
        if scope not in TUN_CLIENTS:fail("Escolha Arti, Psiphon ou Firefox VPN.")
        if scope!="proxy-arti" and bridges is not None:fail("Pontes são exclusivas do Arti.")
        if bridges is not None:
            if not isinstance(bridges,list) or not bridges:fail("Ponte obfs4 ausente.")
            bridges=obfs4_bridges("\n".join(bridges))
        if self.load():fail("Existe um túnel anterior. Restaure-o primeiro.")
        if not self.installed(scope):fail("Instale o perfil completo com Blocky.")
        if self.preflight()!=egress:fail("Conectividade mudou após o plano. Prepare novamente.")
        with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
        u=str(uuid.uuid4())
        j={"schema":1,"owner":self.m.owner,"uuid":u,"scope":scope,"dev":"pmt"+u[:8],"phase":"preparing","egress":egress,"port":port,"parent":proc_identity(os.getpid())}
        j["transport"]="psiphon" if scope=="guardvpn" else "firefoxvpn" if scope==FX_SCOPE else "obfs4" if bridges else "direct"
        self.save(j)
        try:
            # Independent watchdog survives Ctrl+C, SIGTERM or abrupt panel death.
            self.start_guard(j)
            if bridges:self.start_pair(j,bridges)
            else:self.start_pair(j)
            # Cold bootstrap may take time. No host routes changed yet.
            deadline=time.monotonic()+150
            with probe_window(deadline):
                j["bootstrap_ip"]=self.bootstrap(j,scope,deadline)
            self.check_lyrebird(j)
            if self.egress()!=egress:fail("Rede mudou durante o bootstrap.")
            dev=j["dev"]
            if Path("/sys/class/net",dev).exists():fail("Nome da interface TUN já ocupado.")
            self.nm("connection","add","save","no","type","tun","con-name",TUN_PREFIX+u,"ifname",dev,"connection.uuid",u,
                    "connection.autoconnect","no","tun.mode","tun","tun.owner",str(os.getuid()),
                    "ipv4.method","manual","ipv4.addresses","192.0.2.1/30","ipv4.never-default","yes",
                    "ipv6.method","manual","ipv6.addresses","fd7b:706d:7475::1/126","ipv6.never-default","yes")
            self.nm("connection","up","uuid",u)
            # No setup flags: NetworkManager is sole owner of interface configuration.
            log_path=self.work(j)/"tun2proxy.log"
            with os.fdopen(os.open(log_path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600),"wb") as log:
                self.proc=subprocess.Popen([tool("tun2proxy-bin"),"--tun",dev,"--proxy",f"socks5://127.0.0.1:{port}","--dns","virtual","--dns-addr",TUN_DNS,"--ipv6-enabled","--verbosity","error","--exit-on-fatal-error"],env=clean_env(),stdin=subprocess.DEVNULL,stdout=log,stderr=log)
            j["process"]=proc_identity(self.proc.pid);self.save(j)
            # The process may initialize quickly; still check it before routes.
            time.sleep(.35)
            if not j["process"] or self.proc.poll() is not None:
                try:detail=regular(log_path,1_000_000).decode(errors="replace")[-1500:]
                except (OSError,Problem):detail=""
                fail("Tun2proxy não abriu a interface existente. Nenhuma rota pública foi instalada. "+detail)
            # Only own temporary profile is changed. More-specific LAN/other
            # policy routes can still bypass; this is not a kill switch.
            self.nm("connection","modify","--temporary","uuid",u,
                    "ipv4.routes","0.0.0.0/1,128.0.0.0/1","ipv4.route-metric","5",
                    "ipv4.dns",TUN_DNS,"ipv4.dns-priority","-42000","ipv4.dns-search","~.",
                    "ipv6.routes","::/1,8000::/1","ipv6.route-metric","5","ipv6.dns-priority","-42000")
            if proc_identity(j.get("guard",{}).get("pid"))!=j.get("guard") or not j.get("guard"):fail("Monitor independente indisponível.")
            self.nm("device","reapply",dev)
            # Prove bound rootless egress still works after changing public routes.
            # test() already proves HTTPS through TUN and compares relay
            # egress for Psiphon/Firefox. Avoid repeating the same request.
            detail=self.test(j,startup=True)
            j.pop("bootstrap_ip",None)
            j["phase"]="active";self.save(j)
            last=self.root/"tunnel-last.json"
            if last.is_file():last.unlink()
            return detail
        except BaseException as e:
            try:self.stop()
            except Exception as recovery:fail(str(e)+"; recuperação pendente: "+str(recovery))
            if isinstance(e,(KeyboardInterrupt,SystemExit)):raise
            fail(str(e)+" — rede anterior restaurada.")
    def monitor_guard(self):
        while True:
            try:
                j=self.load()
                if j and j["phase"]=="active" and j.get("parent")==proc_identity(os.getpid()):
                    g=j.get("guard")
                    if not g or proc_identity(g.get("pid"))!=g:
                        with self.m.exclusive():
                            latest=self.load()
                            if latest and latest["uuid"]==j["uuid"] and latest["phase"]=="active":
                                self.stop();atomic_json(self.root/"tunnel-last.json",{"message":"TUN restaurado: monitor independente encerrou.","time":dt.datetime.now().isoformat(timespec="seconds")})
            except Exception:pass
            time.sleep(4)
    def watch(self,token):
        initial=self.load()
        if not initial or initial["uuid"]!=token:return
        ident=proc_identity(os.getpid())
        if not ident:return
        atomic_json(self.guard_path(initial),ident)
        while True:
            j=self.load()
            if not j or j["uuid"]!=token:return
            parent=j.get("parent")
            reason=None
            if not parent or proc_identity(parent.get("pid"))!=parent:reason="Painel encerrado."
            elif j["phase"]=="active":
                try:
                    p=j.get("process")
                    if not p or proc_identity(p.get("pid"))!=p:fail("Tun2proxy encerrou.")
                    self.current_routes(j)
                    self.check_lyrebird(j)
                    self.check_psiphon(j)
                    if j["scope"]==FX_SCOPE:self.check_fx(j)
                    for k in ("blocky","sing-box",TUN_STACKS[j["scope"]]):
                        q=self.owned(j,k)
                        if not q or not q.get("State",{}).get("Running"):fail("Proxy dedicado parou.")
                except Exception as e:reason=str(e)
            if reason:
                try:
                    with self.m.exclusive():
                        latest=self.load()
                        if latest and latest["uuid"]==token:
                            with contextlib.suppress(OSError,Problem):
                                self.record_incident(latest,reason)
                            self.stop();atomic_json(self.root/"tunnel-last.json",{"message":"TUN restaurado pelo monitor: "+reason,"time":dt.datetime.now().isoformat(timespec="seconds")})
                    return
                except Exception:
                    # Retry while recovery record exists; never delete other profiles.
                    time.sleep(5);continue
            time.sleep(4)

# DNS Guard: only the active NM device is modified, never its saved profile.
# The private relay proves the system resolver reached our socket and forwards
# ordinary DNS messages only to the selected, owned loopback endpoint.
import socketserver
DNS_ACTIONS=("dns-use","dns-stop","dns-test")
DNS_STACKS={"dns-privacy":"blocky","dns-recursive":"blocky","dnscrypt-hub":"blocky","numa-dns":"numa","digitdns-suite":"digitdns"}
DNS_STACKS.update({s:"blocky" for s in (*GUARD,"guardvpn")})  # recovery of old sessions
DNS_PROPS=("dns","ignore-auto-dns","dns-priority","dns-search")
DNS_PRIORITY=-42000
NM_BUS="org.freedesktop.NetworkManager"
NM_PATH="/org/freedesktop/NetworkManager"
NM_DEVICE=NM_BUS+".Device"
DNS_IDENTITY=("boot","object","connection","uuid","dev","nm_owner")
DNS_CHALLENGE_RE=re.compile(r"pm-[a-f0-9]{32}\.example\.org\Z")

def dns_endpoint(scope,key):
    if scope=="individual":
        if key not in CATALOG or CATALOG[key]["kind"]!="DNS":fail("Selecione um resolvedor DNS.")
    elif DNS_STACKS.get(scope)!=key:fail("Selecione a entrada DNS da stack.")
    p=slots(scope,key)
    udp=[x["host"] for x in p if x["label"]=="DNS" and x["proto"]=="udp"]
    tcp=[x["host"] for x in p if x["label"]=="DNS" and x["proto"]=="tcp"]
    if len(udp)!=1 or udp!=tcp:fail("Portas DNS incompatíveis.")
    return udp[0]

def bus_value(obj,typ):
    if not isinstance(obj,dict) or obj.get("type")!=typ or "data" not in obj:fail("Resposta D-Bus incompatível: "+typ)
    return obj["data"]

def dbus_variant(mapping,key,typ,default=None):
    if key not in mapping:return default
    return bus_value(mapping[key],typ)

def dns_snapshot(applied):
    # NetworkManager serializes dns-data (modern), or deprecated network-order
    # DNS addresses. Never store Wi-Fi credentials or unrelated properties.
    result={}
    for fam in ("ipv4","ipv6"):
        m=applied.get(fam)
        if not isinstance(m,dict):fail("Perfil sem configurações IPv4/IPv6.")
        method=dbus_variant(m,"method","s","")
        values=dbus_variant(m,"dns-data","as",None)
        if values is None:
            raw=dbus_variant(m,"dns","au" if fam=="ipv4" else "aay",[])
            try:
                values=[str(ipaddress.ip_address(int(x).to_bytes(4,sys.byteorder) if fam=="ipv4" else bytes(x))) for x in raw]
            except (ValueError,TypeError,OverflowError):fail("DNS anterior ilegível.")
        result[fam]={"method":method,"dns":values,"ignore-auto-dns":dbus_variant(m,"ignore-auto-dns","b",False),
                     "dns-priority":dbus_variant(m,"dns-priority","i",0),"dns-search":dbus_variant(m,"dns-search","as",[])}
    validate_dns_snapshot(result)
    return result

def validate_dns_snapshot(s):
    if not isinstance(s,dict) or set(s)!={"ipv4","ipv6"}:fail("Snapshot DNS inválido.")
    for fam,m in s.items():
        if not isinstance(m,dict) or set(m)!=set(DNS_PROPS)|{"method"}:fail("Snapshot DNS inválido.")
        if not isinstance(m["method"],str) or not re.fullmatch(r"[a-z-]{1,30}",m["method"]):fail("Método DNS inválido.")
        if type(m["ignore-auto-dns"])!=bool or type(m["dns-priority"])!=int or not -(2**31)<=m["dns-priority"]<2**31:fail("Prioridade DNS inválida.")
        for k in ("dns","dns-search"):
            if not isinstance(m[k],list) or len(m[k])>128 or any(not isinstance(v,str) or not v or len(v)>1024 or re.search(r"[\s,\x00]",v) for v in m[k]):
                fail("Lista DNS original não restaurável pelo nmcli.")
    return s

def dns_goal(original,port):
    desired={fam:dict(m) for fam,m in original.items()}
    for fam,m in desired.items():
        if m["method"] in ("disabled","ignore"):continue
        m.update({"dns":[f"dns+udp://127.0.0.1:{port}"] if fam=="ipv4" else [],
                  "ignore-auto-dns":True,"dns-priority":DNS_PRIORITY,"dns-search":["~."] if fam=="ipv4" else []})
    return desired

def dns_same(a,b):
    # Some NM builds canonicalize DNS URI to an equivalent plain address.
    # For a high port, only the exact URI (or addr:port representation) suffices.
    def canonical(s):
        return {fam:{**m,"dns":[x.removeprefix("dns+udp://") for x in m["dns"]]} for fam,m in s.items()}
    return canonical(a)==canonical(b)

def dns_partial_owned(current,original,desired):
    for fam in ("ipv4","ipv6"):
        if current[fam]["method"]!=original[fam]["method"]:return False
        for k in DNS_PROPS:
            v=current[fam][k]
            if k=="dns":
                normalize=lambda a:[x.removeprefix("dns+udp://") for x in a]
                if normalize(v) not in (normalize(original[fam][k]),normalize(desired[fam][k])):return False
            elif v not in (original[fam][k],desired[fam][k]):return False
    return True

def dns_modify_args(current,target):
    args=[]
    for fam in ("ipv4","ipv6"):
        if current[fam]["method"]!=target[fam]["method"]:fail("Método de rede alterado externamente.")
        for k in DNS_PROPS:
            v=target[fam][k]
            if current[fam][k]==v:continue
            if isinstance(v,list):v=",".join(v)
            elif type(v)==bool:v="yes" if v else "no"
            args.extend([fam+"."+k,str(v)])
    return args

def dns_read_question(query):
    # Parse only an ordinary one-question diagnostic; all messages are forwarded
    # unchanged, including DNSSEC, EDNS and TCP frames.
    if len(query)<17 or len(query)>65535:return None
    ident,flags,qd,an,ns,ar=struct.unpack("!6H",query[:12])
    if qd!=1 or flags&0xF800 or an or ns:return None
    labels=[];i=12
    while i<len(query):
        size=query[i];i+=1
        if size==0:break
        if size>63 or i+size>len(query):return None
        try:labels.append(query[i:i+size].decode("ascii").lower())
        except UnicodeError:return None
        i+=size
        if i>255:return None
    if i+4>len(query):return None
    qt,qc=struct.unpack("!HH",query[i:i+4])
    return ".".join(labels),qt,qc,i+4,ident,flags

def dns_recv_n(sock,n,deadline=None):
    chunks=bytearray()
    while len(chunks)<n:
        if deadline is not None:
            left=deadline-time.monotonic()
            if left<=0:raise TimeoutError("Tempo de resposta DNS esgotado.")
            sock.settimeout(budget(left))
        elif getattr(_PROBE,"end",None) is not None:sock.settimeout(budget(3))
        data=sock.recv(n-len(chunks))
        if not data:raise OSError("Quadro DNS incompleto")
        chunks.extend(data)
    return bytes(chunks)

class DNSRelay:
    def __init__(self,upstream,challenge_path):
        self.upstream=upstream;self.challenge_path=challenge_path;self.limit=threading.BoundedSemaphore(64)
        relay=self
        class Bounded:
            daemon_threads=True
            allow_reuse_address=False
            def process_request(self,request,address):
                if not relay.limit.acquire(False):
                    self.shutdown_request(request);return
                try:super().process_request(request,address)
                except Exception:relay.limit.release();raise
            def process_request_thread(self,request,address):
                try:super().process_request_thread(request,address)
                finally:relay.limit.release()
            def handle_error(self,*args):pass
        class UDP(Bounded,socketserver.ThreadingUDPServer):max_packet_size=65535
        class TCP(Bounded,socketserver.ThreadingTCPServer):request_queue_size=64
        class UHandler(socketserver.BaseRequestHandler):
            def handle(self):
                query,sock=self.request
                try:
                    answer=relay.forward(query,False)
                    if answer:sock.sendto(answer,self.client_address)
                except (OSError,Problem,ValueError):pass
        class THandler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(5)
                try:
                    for _ in range(32):
                        n=struct.unpack("!H",dns_recv_n(self.request,2))[0]
                        query=dns_recv_n(self.request,n);answer=relay.forward(query,True)
                        if not answer:return
                        self.request.sendall(struct.pack("!H",len(answer))+answer)
                except (OSError,Problem,ValueError):pass
        for _ in range(20):
            tcp=TCP(("127.0.0.1",0),THandler)
            try:udp=UDP(tcp.server_address,UHandler);break
            except OSError:tcp.server_close()
        else:fail("Não foi possível reservar portas DNS UDP/TCP.")
        self.port=tcp.server_address[1];self.servers=[tcp,udp]
        self.threads=[threading.Thread(target=s.serve_forever,kwargs={"poll_interval":.2},daemon=True) for s in self.servers]
        for t in self.threads:t.start()
    def forward(self,query,tcp):
        if not 12<=len(query)<=65535:return None
        # No logging of names. Only the current random probe is observed.
        q=dns_read_question(query) if query[12:16].lower()==b"\x23pm-" else None
        challenge=""
        if q and DNS_CHALLENGE_RE.fullmatch(q[0]):
            try:challenge=regular(self.challenge_path,128).decode().strip()
            except (Problem,OSError,UnicodeError):pass
        is_probe=bool(q and q[0]==challenge)
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
            sock.settimeout(5);sock.connect(("127.0.0.1",self.upstream))
            if tcp:
                sock.sendall(struct.pack("!H",len(query))+query);answer=dns_recv_n(sock,struct.unpack("!H",dns_recv_n(sock,2))[0])
            else:sock.send(query);answer=sock.recv(65535)
        if len(answer)<12 or answer[:2]!=query[:2] or not answer[2]&0x80:return None
        if is_probe and (answer[3]&15) in (0,3):
            # This random name is generated by us, not a user's query history.
            atomic(self.challenge_path.with_suffix(".seen"),challenge)
        return answer
    def close(self):
        for s in self.servers:s.shutdown();s.server_close()

class DNSNetwork:
    def bus(self,*args):
        return read_json(run([tool("busctl") or fail("busctl indisponível."),"--system","--no-pager","--allow-interactive-authorization=no","--json=short",*args],10).stdout)
    def nm(self,*args):
        return run([tool("nmcli") or fail("nmcli indisponível."),"--wait","12",*args],20).stdout
    def prop(self,path,iface,name,typ):
        return bus_value(self.bus("get-property",NM_BUS,path,iface,name),typ)
    def backend(self):
        mode=self.prop(NM_PATH+"/DnsManager",NM_BUS+".DnsManager","Mode","s")
        if mode not in ("systemd-resolved","dnsmasq","dnsconfd"):fail("Backend DNS não suporta ou não confirmou portas personalizadas: "+str(mode))
        return mode
    def permissions(self):
        perms=dict(line.rsplit(":",1) for line in self.nm("-t","-f","PERMISSION,VALUE","general","permissions").splitlines() if ":" in line)
        if perms.get(NM_BUS+".network-control")!="yes":fail("NetworkManager não autorizou controle de rede sem autenticação.")
    def active(self):
        rows=self.nm("-t","-f","TYPE,DEVICE","connection","show","--active").splitlines()
        active=[]
        # Conservatively allow one physical uplink. Don't override split DNS or VPN.
        for line in rows:
            typ,sep,dev=line.partition(":")
            if not sep:fail("Conexões NetworkManager ilegíveis.")
            if typ=="loopback":continue
            if typ not in ACTIVE_TYPES or not IFACE_RE.fullmatch(dev):
                fail("Conexão adicional/virtual ativa: "+typ+". Desative VPNs ou outras conexões primeiro.")
            active.append(dev)
        if len(active)!=1:fail("DNS Guard requer uma única conexão física ativa.")
        r4=route_device(4,"1.1.1.1")
        r6=route_device(6,"2606:4700:4700::1111",required=False)
        if r4["dev"]!=active[0] or (r6 and r6["dev"]!=active[0]):fail("Rotas IPv4/IPv6 não pertencem à mesma conexão física.")
        return active[0]
    def owner(self):
        x=bus_value(self.bus("call","org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","GetNameOwner","s",NM_BUS),"s")
        if isinstance(x,list) and len(x)==1:x=x[0]
        if not isinstance(x,str) or not re.fullmatch(r":[0-9]+\.[0-9]+",x):fail("Identidade NetworkManager inválida.")
        return x
    def connection_alive(self,snapshot):
        if self.owner()!=snapshot["nm_owner"]:fail("NetworkManager reiniciou; confirme a rede antes de recuperar. Registro preservado.")
        paths=self.prop(NM_PATH,NM_BUS,"ActiveConnections","ao")
        if not isinstance(paths,list):fail("Conexões ativas ilegíveis.")
        return snapshot["connection"] in paths
    def get(self,dev):
        if not isinstance(dev,str) or not IFACE_RE.fullmatch(dev):fail("Interface DNS inválida.")
        owner=self.owner()
        obj=bus_value(self.bus("call",NM_BUS,NM_PATH,NM_BUS,"GetDeviceByIpIface","s",dev),"o")
        if isinstance(obj,list) and len(obj)==1:obj=obj[0]
        if not isinstance(obj,str) or not re.fullmatch(r"/org/freedesktop/NetworkManager/Devices/[0-9]+",obj):fail("Objeto de interface inválido.")
        connection=self.prop(obj,NM_DEVICE,"ActiveConnection","o")
        if not isinstance(connection,str) or not re.fullmatch(r"/org/freedesktop/NetworkManager/ActiveConnection/[0-9]+",connection):fail("Conexão não está ativa.")
        uid=self.prop(connection,NM_BUS+".Connection.Active","Uuid","s")
        if str(uuid.UUID(uid))!=uid:fail("UUID da conexão inválido.")
        data=bus_value(self.bus("call",NM_BUS,obj,NM_DEVICE,"GetAppliedConnection","u","0"),"a{sa{sv}}t")
        if not isinstance(data,list) or len(data)!=2 or not isinstance(data[0],dict) or type(data[1])!=int:fail("Snapshot de conexão incompatível.")
        conn,version=data
        if dbus_variant(conn.get("connection",{}),"uuid","s")!=uid:fail("Conexão mudou durante consulta.")
        if self.owner()!=owner:fail("NetworkManager reiniciou durante a leitura.")
        return {"dev":dev,"object":obj,"connection":connection,"uuid":uid,"version":version,"settings":dns_snapshot(conn),"boot":tunnel_boot(),"nm_owner":owner}
    def modify(self,expected,target,verify=True):
        # nmcli internally uses Reapply. Re-read immediately before making only
        # DNS changes. Never use connection modify, reactivation, or reapply all.
        current=self.get(expected["dev"])
        if current!=expected:fail("Conexão ou DNS alterado durante operação.")
        args=dns_modify_args(current["settings"],target)
        if args:self.nm("device","modify",current["dev"],*args)
        result=self.get(current["dev"])
        if any(result[k]!=current[k] for k in DNS_IDENTITY) or (verify and not dns_same(result["settings"],target)):
            fail("NetworkManager não confirmou o DNS solicitado.")
        return result
    def effective(self,dev,port):
        # NM lists active DNS contributions. Port acceptance and actual routing
        # are independently checked via a random system lookup.
        data=self.prop(NM_PATH+"/DnsManager",NM_BUS+".DnsManager","Configuration","aa{sv}")
        if not isinstance(data,list):fail("Configuração DNS efetiva ilegível.")
        names=[]
        for entry in data:
            if not isinstance(entry,dict):fail("Configuração DNS efetiva ilegível.")
            servers=dbus_variant(entry,"nameservers","as",[])
            if servers:
                names.extend((dbus_variant(entry,"interface","s",""),s) for s in servers)
        if not any(iface in ("",dev) and server.removeprefix("dns+udp://") in ("127.0.0.1",f"127.0.0.1:{port}") for iface,server in names):
            fail("NetworkManager não publicou o resolvedor local.")
        if any(server.removeprefix("dns+udp://") not in ("127.0.0.1",f"127.0.0.1:{port}") for _,server in names):
            # Some NM versions expose lower-priority entries even when excluded.
            # Fail conservatively; don't claim exclusive system DNS then.
            fail("NetworkManager ainda anuncia outros servidores DNS.")
        return True

class DNSGuard:
    def __init__(self,manager,network=None):
        self.m=manager;self.root=manager.root;self.path=self.root/"dns-guard.json"
        self.net=network or DNSNetwork();self.last=self.root/"dns-guard-last.json"
    def paths(self,j):
        return self.root/("dns-guard-"+j["token"]+".ready"),self.root/("dns-guard-"+j["token"]+".probe")
    def load(self):
        if not self.path.exists() and not self.path.is_symlink():return None
        j=read_json(regular(self.path,64000).decode())
        if not isinstance(j,dict) or j.get("schema")!=1 or j.get("owner")!=self.m.owner or not re.fullmatch(r"[a-f0-9]{32}",j.get("token","")) or j.get("phase") not in ("preparing","applying","active","recover"):
            fail("Registro DNS Guard inválido. Preserve-o para recuperação.")
        scope,key=parse_instance(j.get("iid"));p=dns_endpoint(scope,key)
        if j.get("upstream")!=p:fail("Porta DNS de recuperação inválida.")
        o=j.get("original")
        if not isinstance(o,dict) or not IFACE_RE.fullmatch(o.get("dev","")) or any(not isinstance(o.get(k),str) for k in DNS_IDENTITY):fail("Interface de recuperação inválida.")
        validate_dns_snapshot(o.get("settings"))
        if j["phase"]!="preparing":
            if type(j.get("port"))!=int or not 1024<=j["port"]<=65535:fail("Porta DNS Guard inválida.")
            if j.get("desired")!=dns_goal(o["settings"],j["port"]):fail("Plano de recuperação DNS inválido.")
            if j.get("observed") is not None:validate_dns_snapshot(j["observed"])
        return j
    def save(self,j):atomic_json(self.path,j)
    def candidates(self,rows):
        out=[]
        for iid,r in rows.items():
            s,k=parse_instance(iid)
            if s in GUARD or s in RETIRED_SCOPES:continue
            if CATALOG[k]["kind"]!="DNS" or (s!="individual" and DNS_STACKS.get(s)!=k):continue
            ready=all(rows.get(instance(s,dep),{}).get("running") and not rows.get(instance(s,dep),{}).get("incomplete") for dep in (SCOPES[s] if s!="individual" else [k]))
            out.append(dict(iid=iid,scope=s,key=k,port=dns_endpoint(s,k),ready=bool(ready)))
        return out
    def stack_ready(self,iid):
        s,k=parse_instance(iid);p=dns_endpoint(s,k)
        for dep in (SCOPES[s] if s!="individual" else [k]):
            i=instance(s,dep)
            if i not in self.m.records or self.m.records[i].get("incomplete") or not self.m.running(i):
                fail("Inicie todos os componentes da stack selecionada primeiro.")
        return p
    def preflight(self,iid=None,session=None):
        if MAC:fail("DNS do sistema exclusivo do Linux.")
        if self.m.tunnel.load():fail("Restaure o TUN antes de usar DNS Guard.")
        if self.m.session_proxy.load():fail("Restaure o proxy GNOME antes de usar DNS Guard.")
        s=self.m.session_proxy.report() if session is None else session
        if s.get("available") and s.get("mode") not in ("'none'",None):fail("Desative o proxy GNOME externo primeiro.")
        if any(not tool(x) for x in ("nmcli","busctl","ip","getent")):fail("Checklist: nmcli, busctl, ip e getent.")
        self.net.permissions();mode=self.net.backend();dev=self.net.active();original=self.net.get(dev)
        if original["settings"]["ipv4"]["method"] not in ("auto","manual"):fail("DNS Guard requer IPv4 ativo.")
        if iid is not None:self.stack_ready(iid)
        return dict(backend=mode,original=original)
    def report(self,rows,session=None):
        r=dict(ready=False,active=False,managed=False,reason="",backend=None,device=None,iid=None,candidates=self.candidates(rows))
        try:
            j=self.load()
            if self.last.is_file():r["last"]=read_json(regular(self.last,4000).decode())
            if j:
                r.update(managed=True,iid=j["iid"],device=j["original"]["dev"],port=j.get("port"),backend=j.get("backend"),verified=j.get("verified"))
                if j["phase"]=="active":
                    self.verify_state(j)
                    r.update(active=bool(j.get("verified")),ready=True,reason="Consulta de teste confirmada pelo DNS local. Sem captura obrigatória de DNS externo." if j.get("verified") else "Aguardando verificação do caminho DNS.")
                else:r["reason"]="Recuperação pendente. Restaure antes de outras operações."
            else:
                info=self.preflight(session=session)
                r.update(ready=True,device=info["original"]["dev"],backend=info["backend"],reason="Backend detectado. A ativação depende de teste real da porta personalizada.")
        except (Problem,OSError,ValueError,TypeError,KeyError) as e:
            r["reason"]=str(e)[:800]
            if self.path.exists():r["managed"]=True
        return r
    def verify_state(self,j):
        if j["phase"]!="active":fail("Sessão DNS não ativa.")
        self.stack_ready(j["iid"])
        if self.net.backend()!=j["backend"] or self.net.active()!=j["original"]["dev"]:fail("Rede ou backend DNS mudou.")
        cur=self.net.get(j["original"]["dev"])
        if any(cur[k]!=j["original"][k] for k in DNS_IDENTITY) or not dns_same(cur["settings"],j["desired"]):fail("DNS ativo diverge do plano.")
        guard=j.get("guard")
        if not guard or proc_identity(guard.get("pid"))!=guard:fail("Monitor/relay DNS não está ativo.")
        self.net.effective(cur["dev"],j["port"])
    def probe(self,j):
        # Actual UDP and TCP upstream, plus proof the OS path reaches the relay.
        for proto in ("udp","tcp"):dns_test(j["port"],proto)
        _,probe=self.paths(j);name="pm-"+secrets.token_hex(16)+".example.org"
        seen=probe.with_suffix(".seen");seen.unlink(missing_ok=True)
        atomic(probe,name)
        try:
            # The random subdomain may legitimately be NXDOMAIN. It is never
            # synthesized; the relay forwards the original bytes to the stack.
            run([tool("getent") or fail("getent indisponível."),"ahostsv4",name],12,False)
            if not seen.is_file() or regular(seen,128).decode().strip()!=name:
                fail("Consulta de controle não chegou ao relay e à stack DNS local.")
        finally:
            probe.unlink(missing_ok=True);seen.unlink(missing_ok=True)
        out=run([tool("getent"),"ahostsv4","example.org"],12)
        if not out.stdout.strip():fail("Resolução normal do sistema falhou.")
        return dt.datetime.now().isoformat(timespec="seconds")
    def start_guard(self,j):
        ready,_=self.paths(j)
        proc=subprocess.Popen(self_command("--dns-guard-worker",j["token"]),
            env=clean_env(),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        for _ in range(60):
            if proc.poll() is not None:break
            if ready.exists():
                info=read_json(regular(ready,2000).decode())
                if info.get("guard")==proc_identity(proc.pid) and type(info.get("port"))==int and 1024<=info["port"]<=65535:return info
                fail("Identidade do monitor DNS não confirmada.")
            time.sleep(.1)
        fail("Relay DNS independente não iniciou; nenhuma configuração de rede alterada.")
    def start(self,iid,plan):
        if self.load():fail("Restaure o DNS Guard anterior.")
        info=self.preflight(iid)
        if info!=plan:fail("Rede mudou após a confirmação. Prepare novamente.")
        p=self.stack_ready(iid)
        for proto in ("udp","tcp"):dns_test(p,proto)
        j=dict(schema=1,owner=self.m.owner,token=secrets.token_hex(16),phase="preparing",iid=iid,upstream=p,
            backend=info["backend"],original=info["original"],parent=proc_identity(os.getpid()))
        self.save(j)
        try:
            ready=self.start_guard(j);j.update(ready)
            j["desired"]=dns_goal(j["original"]["settings"],j["port"]);j["phase"]="applying";self.save(j)
            if not j.get("guard") or proc_identity(j["guard"].get("pid"))!=j["guard"]:fail("Monitor DNS encerrou antes da alteração.")
            observed=self.net.modify(j["original"],j["desired"],verify=False)
            j["observed"]=observed["settings"];self.save(j)
            if not dns_same(observed["settings"],j["desired"]):fail("NetworkManager não confirmou a porta personalizada.")
            j["phase"]="active";self.save(j)
            self.verify_state(j);j["verified"]=self.probe(j);self.save(j)
            self.last.unlink(missing_ok=True)
            return "DNS do sistema ativado e consulta de controle confirmada. Stack: "+iid+"."
        except BaseException as e:
            try:msg=self.stop()
            except Exception as restore:fail(str(e)+"; recuperação DNS pendente: "+str(restore))
            if isinstance(e,(KeyboardInterrupt,SystemExit)):raise
            fail(str(e)+"; "+msg)
    def stop(self):
        j=self.load()
        if not j:return "Nenhuma sessão DNS Guard."
        if j["phase"]!="preparing" and j["original"]["boot"]==tunnel_boot():
            o=j["original"]
            try:cur=self.net.get(o["dev"]) if self.net.connection_alive(o) else None
            except Exception:
                # Do not discard recovery data on transient NM failures.
                fail("Não foi possível consultar a conexão anterior. Recuperação preservada.")
            if cur and all(cur[k]==o[k] for k in DNS_IDENTITY):
                if not dns_same(cur["settings"],o["settings"]):
                    if not dns_same(cur["settings"],j["desired"]) and not (j.get("phase") in ("applying","recover") and (dns_partial_owned(cur["settings"],o["settings"],j["desired"]) or (j.get("observed") and dns_same(cur["settings"],j["observed"])))):
                        fail("DNS alterado externamente; não sobrescrito. Registro preservado.")
                    j["phase"]="recover"
                    self.save(j)
                    self.net.modify(cur,o["settings"])
            # A different active connection/boot cannot inherit device-only
            # modifications. Never touch another connection.
        self.end_worker(j)
        self.path.unlink()
        guard=j.get("guard")
        if isinstance(guard,dict) and guard.get("pid")!=os.getpid():
            for _ in range(60):
                if proc_identity(guard.get("pid"))!=guard:break
                time.sleep(.1)
        for p in self.paths(j):p.unlink(missing_ok=True)
        self.paths(j)[1].with_suffix(".seen").unlink(missing_ok=True)
        return "DNS anterior restaurado ou sessão original encerrada. Perfil salvo e contêineres preservados."
    def test(self,j):
        self.verify_state(j);stamp=self.probe(j);j["verified"]=stamp;self.save(j)
        return "DNS UDP/TCP da stack e consulta pelo resolvedor do sistema confirmados."
    def end_worker(self,j):
        guard=j.get("guard")
        if not guard:return
        pid=guard.get("pid") if isinstance(guard,dict) else None
        if type(pid)!=int or pid<=1 or pid==os.getpid() or proc_identity(pid)!=guard:return
        # Hold the process identity stable even if the PID gets recycled.
        try:
            fd=os.pidfd_open(pid)
        except ProcessLookupError:return
        except (AttributeError,OSError):
            # On older kernels the worker notices journal removal itself.
            return
        try:
            if not hasattr(signal,"pidfd_send_signal") or proc_identity(pid)!=guard:return
            args=(Path("/proc")/str(pid)/"cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            if args[-2:]!=[b"--dns-guard-worker",j["token"].encode()]:
                fail("Identidade do monitor DNS divergente. Registro preservado.")
            signal.pidfd_send_signal(fd,signal.SIGTERM)
            watcher=select.poll();watcher.register(fd,select.POLLIN)
            if not watcher.poll(3000):fail("Monitor DNS ainda ativo. Tente a recuperação novamente.")
        except (FileNotFoundError,ProcessLookupError):pass
        finally:os.close(fd)

    def watch(self,token):
        j=self.load()
        if not j or j["token"]!=token or j["phase"]!="preparing":return
        ready,probe=self.paths(j);relay=DNSRelay(j["upstream"],probe)
        last_check=0.0
        try:
            atomic_json(ready,{"guard":proc_identity(os.getpid()),"port":relay.port})
            while True:
                j=self.load()
                if not j or j["token"]!=token:return
                reason=None;parent=j.get("parent")
                if not parent or proc_identity(parent.get("pid"))!=parent:reason="Painel encerrado."
                elif j["phase"]=="active":
                    try:
                        self.verify_state(j)
                        if not all(t.is_alive() for t in relay.threads):fail("Relay DNS encerrou.")
                    except Exception as e:reason=str(e)
                    # Functional upstream failures are also fail-open. No names
                    # are logged or stored by the relay.
                    if not reason and time.monotonic()-last_check>=20:
                        last_check=time.monotonic()
                        try:
                            for proto in ("udp","tcp"):dns_test(j["port"],proto)
                        except Exception as e:reason=str(e)
                if reason:
                    try:
                        with self.m.exclusive():
                            latest=self.load()
                            if latest and latest["token"]==token:
                                self.stop();atomic_json(self.last,{"message":"DNS restaurado pelo monitor: "+reason,"time":dt.datetime.now().isoformat(timespec="seconds")})
                        return
                    except Exception:time.sleep(4);continue
                time.sleep(5)
        finally:relay.close()
    def monitor_guard(self):
        while True:
            try:
                j=self.load()
                if j and j["phase"]=="active" and j.get("parent")==proc_identity(os.getpid()):
                    g=j.get("guard")
                    if not g or proc_identity(g.get("pid"))!=g:
                        with self.m.exclusive():
                            latest=self.load()
                            if latest and latest["token"]==j["token"]:self.stop();atomic_json(self.last,{"message":"DNS restaurado: monitor encerrou.","time":dt.datetime.now().isoformat(timespec="seconds")})
            except Exception:pass
            time.sleep(4)


class Manager:
    def __init__(self,root=None,runtime=None,quadroot=None,settings=None):
        root=root or Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local/share"))/"priv-manager"/"oci"
        self.root=private_dir(Path(root));self.items=private_dir(self.root/"instances");self.backups=private_dir(self.root/"backups")
        if MAC and runtime is None and self.items!=mac_share():fail("Diretório de instâncias fora da área compartilhada.")
        self.rt=runtime or Runtime()
        self.session_proxy=SessionProxy(self.root,settings)
        self.mutex=threading.RLock();self.plans={};self.events=[]
        self.dbpath=self.root/"inventory.json"
        if self.dbpath.exists():
            self.db=read_json(regular(self.dbpath).decode())
        else:
            self.db={"schema":1,"owner":secrets.token_hex(6),"records":{}}
            atomic_json(self.dbpath,self.db)
        if not isinstance(self.db,dict) or not isinstance(self.db.get("owner"),str) or self.db.get("schema")!=1 or not re.fullmatch(r"[0-9a-f]{12}",self.db.get("owner","")) or not isinstance(self.db.get("records"),dict):fail("Inventário do gerenciador inválido.")
        self.owner=self.db["owner"];self.records=self.db["records"];self.tunnel=TransparentTunnel(self);self.dns_guard=DNSGuard(self)
        self.quadroot=Path(quadroot or Path(os.environ.get("XDG_CONFIG_HOME",Path.home()/".config"))/"containers/systemd")
        safe_path(self.root);safe_path(self.quadroot)
        self._legacy=None
        hist=self.root/"history.json"
        if hist.exists():
            try:
                events=read_json(regular(hist).decode())
                if not isinstance(events,list) or not all(isinstance(e,dict) and isinstance(e.get("message"),str) and isinstance(e.get("time"),str) for e in events[:100]):
                    fail("Histórico inválido.")
                self.events=events[:100]
            except (UnicodeError,Problem,OSError):
                self.events=[dict(time=dt.datetime.now().isoformat(timespec="seconds"),message="Histórico inválido. Cópia preservada antes da próxima gravação.")]
                self.bad_history=True
        for field in ("acquired","retained_networks"):
            if not isinstance(self.db.get(field,{}),dict):fail("Inventário inválido em "+field+". Dados preservados.")
        for image,item in self.db.get("acquired",{}).items():
            if (not isinstance(item,dict) or not isinstance(item.get("ref"),str) or "created" not in item
                or any(not isinstance(item.get(k),list) or not all(isinstance(v,str) for v in item[k]) for k in ("tags","users"))):
                fail("Inventário de imagens inválido. Dados preservados.")
        for name,items in self.db.get("retained_networks",{}).items():
            if isinstance(items,str):self.db["retained_networks"][name]=[items]
            elif not isinstance(items,list) or not all(isinstance(i,str) for i in items):fail("Registro de redes inválido.")
        for iid,row in self.records.items():
            scope,key=parse_instance(iid)
            if not isinstance(row,dict) or not isinstance(row.get("image_id"),str) or row.get("scope")!=scope or row.get("key")!=key or not digest(row.get("image_id")) or row.get("mode") not in ("quadlet","manual"):
                fail("Registro OCI inválido. Consulte o inventário antes de recuperar.")
            if row.get("ports")!=slots(scope,key):fail("Portas do inventário divergentes do catálogo.")
    @contextlib.contextmanager
    def exclusive(self):
        with self.mutex:
            if getattr(self,"_locked",False):
                yield
                return
            fd=os.open(self.root/"operation.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd);fail("Outra operação do Priv Manager está em curso.")
            self._locked=True
            try:yield
            finally:
                self._locked=False
                os.close(fd)
    def save(self):atomic_json(self.dbpath,self.db)
    def event(self,msg):
        self.events.insert(0,dict(time=dt.datetime.now().isoformat(timespec="seconds"),message=str(msg)[:450]));self.events=self.events[:100]
        if getattr(self,"bad_history",False):
            hist=self.root/"history.json"
            if hist.is_symlink() or not hist.is_file():return
            os.replace(hist,self.root/("history-invalid-"+now()+".json"))
            self.bad_history=False
        atomic_json(self.root/"history.json",self.events)
    def name(self,iid):parse_instance(iid);return "pm-"+self.owner+"-"+iid
    def net_scope(self,scope,key):
        return instance(scope,key) if scope=="individual" else scope
    def netname(self,scope,key):
        return "pm-"+self.owner+"-net-"+self.net_scope(scope,key)
    def path(self,iid):
        parse_instance(iid);return self.items/iid
    def unitpath(self,iid):return self.quadroot/(self.name(iid)+".container")
    def unit(self,iid):return self.name(iid)+".service"
    def verify_net(self,scope,key,create=False,n=None):
        name=self.netname(scope,key)
        scope=self.net_scope(scope,key)
        if n is None:n=self.rt.inspect("network",name)
        if not n and create:
            self.rt.pm("network","create","--driver","bridge","--label","io.priv-manager.owner="+self.owner,"--label","io.priv-manager.scope="+scope,name)
            n=self.rt.inspect("network",name)
        if not n:fail("Rede privada ausente.")
        labels=n.get("labels") or n.get("Labels") or {}
        if labels.get("io.priv-manager.owner")!=self.owner or labels.get("io.priv-manager.scope")!=scope or n.get("driver")!="bridge":fail("Rede existente não pertence ao gerenciador ou não é bridge.")
        return name
    def owned(self,iid,p=None):
        row=self.records.get(iid)
        if p is None:p=self.rt.inspect("container",self.name(iid))
        if not p:return None
        labels=(p.get("Config") or {}).get("Labels") or {}
        if not row or labels.get("io.priv-manager.owner")!=self.owner or labels.get("io.priv-manager.instance")!=iid:
            fail(f"Contêiner {self.name(iid)} não pertence ao inventário atual.")
        if as_id(p.get("Image"))!=as_id(row["image_id"]):fail("Imagem do contêiner diverge do inventário.")
        if row.get("container_id") and as_id(p.get("Id"))!=row["container_id"]:fail("Identificador do contêiner diverge do inventário.")
        return p
    def running(self,iid):
        p=self.owned(iid)
        return bool(p and (p.get("State") or {}).get("Running"))
    def container_args(self,iid,row):
        scope,key=parse_instance(iid);d=self.path(iid);conf=CATALOG[key]["config"]
        private_dir(d);private_dir(d/"data")
        if conf:
            active_config=regular(d/conf,256000)
            if key=="blocky" and scope in GUARD:tun_blocky(active_config)
        a=["--pull=never","--network",self.netname(scope,key),"--network-alias",key,
           "--label","io.priv-manager.owner="+self.owner,"--label","io.priv-manager.instance="+iid,
           "--cap-drop=ALL","--security-opt=no-new-privileges","--image-volume=ignore","--ipc=private","--pid=private","--pids-limit=256","--memory=768m","--cpus=2"]
        # User 0 inside the *rootless* user namespace maps to the invoking user.
        # Blocky runs unprivileged with the mapped invoking user (UID 100).
        if key=="blocky":a+=["--userns=keep-id:uid=100,gid=100","--user=100:100"]
        elif key=="arti" and row.get("runtime_profile")==ARTI_PROFILE:a+=ARTI_USER_ARGS
        else:a+=["--user=0:0"]
        if key=="digitdns":a+=["--cap-add=NET_BIND_SERVICE"]
        if key in ("blocky","routedns","unbound","dnscrypt-proxy","sing-box","tor","arti"):
            a+=["--read-only","--tmpfs","/tmp:rw,nosuid,nodev,size=64m"]
        for p in row["ports"]:
            if iid in GUARD_RELAYS and row.get("private_relay"):continue
            a+=["--publish",f"127.0.0.1:{p['host']}:{p['internal']}/{p['proto']}"]
        def mount(src,dest,read=False):a.extend(["--volume",safe_path(src)+":"+dest+((":ro" if read else ":rw")+("" if MAC else ",Z"))])
        if key=="blocky":
            mount(d/conf,"/app/config.yml",True);mount(d/"data","/app/cache")
        elif key=="routedns":mount(d/conf,"/config.toml",True)
        elif key=="numa":mount(d/conf,"/root/.config/numa/numa.toml",True);mount(d/"data","/var/lib/numa")
        elif key=="digitdns":
            mount(private_dir(d/"data"/"app"),"/app/data");mount(private_dir(d/"data"/"certs"),"/app/certs")
        else:
            mount(d/conf,"/config/"+conf,True);mount(d/"data","/data")
        return a
    def command(self,key):
        return {
            "blocky":([],[]),"routedns":([],["/config.toml"]),
            "unbound":(["--entrypoint","/usr/sbin/unbound"],["-d","-c","/config/unbound.conf"]),
            "dnscrypt-proxy":(["--entrypoint","/usr/sbin/dnscrypt-proxy"],["-config","/config/config.toml"]),
            "numa":([],["-c","/root/.config/numa/numa.toml"]),
            "digitdns":([],["-web-port","27586"]),
            "psiphon":(["--entrypoint","/usr/local/bin/psiphon"],["-config","/config/config.json"]),
            "sing-box":([],["-D","/data","-c","/config/config.json","run"]),
            "tor":(["--entrypoint","/usr/bin/tor"],["-f","/config/torrc"]),
            "arti":(["--entrypoint","/usr/bin/arti"],["-c","/config/config.toml","proxy"])
        }[key]
    def expected_quadlet(self,iid,row):
        scope,key=parse_instance(iid);extra,cmd=self.command(key)
        a=self.container_args(iid,row)+extra
        # The .container owns the podman run lifecycle. For startup ordering in
        # a stack, require preceding components in the fixed dependency graph.
        lines=["[Unit]","Description=Priv Manager "+CATALOG[key]["name"]+" ("+scope+")"]
        if scope!="individual":
            prev=SCOPES[scope][:SCOPES[scope].index(key)]
            units=[self.unit(instance(scope,x)) for x in prev]
            if units:lines+=["Requires="+" ".join(units),"After="+" ".join(units)]
        lines+=["[Container]","Image="+row["image_id"],"ContainerName="+self.name(iid),
                "GlobalArgs=--remote=false","PodmanArgs="+" ".join(qquote(x) for x in a)]
        if cmd:lines+=["Exec="+" ".join(qquote(x) for x in cmd)]
        lines+=["[Service]","Restart=on-failure","RestartSec=10","TimeoutStartSec=180","TimeoutStopSec=45","UnsetEnvironment=CONTAINER_HOST CONTAINER_CONNECTION CONTAINER_SSHKEY CONTAINERS_CONF CONTAINERS_CONF_OVERRIDE CONTAINERS_STORAGE_CONF STORAGE_DRIVER STORAGE_OPTS"]
        if row.get("autostart"):lines+=["[Install]","WantedBy=default.target"]
        return "\n".join(lines)+"\n"
    def quad_dir(self):
        self.quadroot.mkdir(parents=True,exist_ok=True,mode=0o700)
        if self.quadroot.is_symlink() or self.quadroot.stat().st_uid!=os.getuid() or self.quadroot.stat().st_mode&0o022:fail("Diretório Quadlet inseguro.")
    def quad_verify(self,iid):
        p=self.unitpath(iid)
        if regular(p).decode()!=self.expected_quadlet(iid,self.records[iid]):
            fail("Quadlet alterado fora do Priv Manager. Operação bloqueada.")
        o=self.rt.sc("show",self.unit(iid),"--property=SourcePath,LoadState,FragmentPath,DropInPaths",check=False)
        d=dict(x.split("=",1) for x in o.stdout.splitlines() if "=" in x)
        if o.returncode or d.get("LoadState")!="loaded" or d.get("SourcePath")!=str(p) or d.get("DropInPaths"):
            fail("Unidade Quadlet não foi gerada a partir do arquivo esperado.")
    def materialize(self,iid,row):
        if row.get("tunnel_only"):return
        self.verify_net(row["scope"],row["key"])
        if row["mode"]=="quadlet":
            self.quad_dir();p=self.unitpath(iid)
            if p.exists() or p.is_symlink():fail("Já existe arquivo Quadlet com esse nome.")
            atomic(p,self.expected_quadlet(iid,row))
        else:
            if self.rt.exists("container",self.name(iid)):fail("Nome de contêiner já ocupado.")
            row.pop("container_id",None)
            extra,cmd=self.command(row["key"])
            self.rt.pm("create","--name",self.name(iid),*self.container_args(iid,row),*extra,row["image_id"],*cmd,timeout=120)
            owned=self.owned(iid)
            if not owned:fail("Criação do contêiner não confirmada.")
            row["container_id"]=as_id(owned["Id"]);self.save()
    def dematerialize(self,iid):
        row=self.records[iid]
        if self.running(iid):fail("Pare o serviço antes de alterar sua instalação.")
        if row["mode"]=="quadlet":
            # Removal also disables the generated autostart link on daemon-reload.
            path=self.unitpath(iid)
            if row.get("incomplete"):
                if path.exists():
                    if regular(path).decode()!=self.expected_quadlet(iid,row):fail("Quadlet de instalação incompleta diverge do gerenciador.")
                    o=self.rt.sc("show",self.unit(iid),"--property=SourcePath,LoadState",check=False)
                    props=dict(x.split("=",1) for x in o.stdout.splitlines() if "=" in x)
                    if props.get("LoadState")=="loaded" and props.get("SourcePath")!=str(path):fail("Unidade de origem divergente.")
                    path.unlink()
            else:self.quad_verify(iid);path.unlink()
            self.rt.sc("daemon-reload")
        p=self.owned(iid)
        if p:self.rt.pm("rm",as_id(p["Id"]))
    def backup(self,iid):
        if self.running(iid):fail("Pare o serviço antes do backup consistente.")
        dest=private_dir(self.backups/iid)/now()
        dest.mkdir(mode=0o700)
        try:
            copy_tree(self.path(iid),dest/"files")
            atomic_json(dest/"record.json",self.records[iid])
            return dest.name
        except Exception:
            shutil.rmtree(dest);raise
    def backups_for(self,iid):
        d=self.backups/iid
        if not d.is_dir() or d.is_symlink():return []
        return sorted([p.name for p in d.iterdir() if p.is_dir() and not p.is_symlink() and STAMP.fullmatch(p.name)],reverse=True)

    def affecting_session(self,ids):
        j=self.session_proxy.load()
        if not j:return False
        scope,key=parse_instance(j["iid"])
        protected={j["iid"]} if scope=="individual" else {instance(scope,k) for k in SCOPES[scope]}
        return any(i in protected for i in ids)
    def routing_state(self,rows,cap=None):
        status=self.session_proxy.report()
        tunnel=self.tunnel.report(status,cap)
        try:tunnel["fx"]=self.tunnel.fx_account_report()
        except (Problem,OSError,ValueError,KeyError,TypeError,AttributeError) as e:tunnel["fx"]={"installed":False,"running":False,"error":str(e)[:200]}
        try:tunnel["arti_bridges_saved"]=bool(self.tunnel.arti_bridges())
        except (Problem,OSError,UnicodeError):tunnel["arti_bridges_saved"]=False
        return {"session":status,"candidates":[],"tunnel":tunnel,"dns":self.dns_guard.report(rows,status)}

    def policy_state(self,scope):
        b=instance(scope,"blocky");r=instance(scope,"sing-box")
        if b not in self.records or r not in self.records:return None
        raw=self.config(b);router=self.config(r)
        try:opts=policy_read(raw,scope)
        except Exception:
            opts=dict(primary="cloudflare",secondary="",list="basic",deny="",allow="",advanced=True)
        routers=[legacy_router(scope),router_v19(scope),router_v21(scope),router_v23(scope),guard_router(scope),guard_router(scope,True)]
        # Recognize existing templates; new tunnel copies use Blocky as final.
        for shared in (False,True):
            previous=json.loads(guard_router(scope,shared))
            previous["dns"]["final"]="secure"
            previous["dns"]["rules"]=previous["dns"]["rules"][1:]
            routers.append(json.dumps(previous,indent=2))
        opts["advanced"]|=router not in routers
        opts["stamp"]=route_digest([raw,router])
        opts["fast_reject_available"]=router in (router_v21(scope),router_v23(scope))
        opts["legacy"]=router in (legacy_router(scope),router_v19(scope))
        if scope in GUARD:
            import yaml
            try:
                c=yaml.safe_load(raw)
                opts["legacy"] |= c["blocking"].get("blockType")!="zeroIP"
                opts["privacy"]=c.get("log",{}).get("privacy") is True and c.get("queryLog",{}).get("type")=="none"
                opts["cache"]=c.get("caching")==cache_policy(opts) and c.get("prometheus")==GUARD_STATS
            except Exception:opts["cache"]=False
            if not opts.get("privacy") and not opts["advanced"]:opts["fast_reject_available"]=True
            opts["private"]=bool(self.records.get(instance(scope,GUARD[scope]),{}).get("private_relay"))
            opts["upgrade"]=opts["legacy"] or not opts["cache"] or not opts["private"]
        cached=self.path(b)/"data"/cache_name(opts["list"])
        if opts["list"] in ("hosts","hagezi") and cached.is_file() and not cached.is_symlink() and not cached.parent.is_symlink():
            opts["updated"]=dt.datetime.fromtimestamp(cached.stat().st_mtime).isoformat(timespec="minutes")
            opts["size"]=cached.stat().st_size
        return opts

    def policy_check(self,s,opts):
        if s not in GUARD:fail("Perfil GuardVPN inválido.")
        ids=[instance(s,k) for k in SCOPES[s]]
        if any(i not in self.records or self.records[i].get("incomplete") for i in ids):fail("Complete a instalação antes de alterar o filtro.")
        if self.tunnel.load() or self.dns_guard.load() or self.affecting_session(ids):fail("Restaure a sessão primeiro.")
        if any(self.running(i) for i in ids):fail("Pare a suíte antes de salvar.")
        state=self.policy_state(s)
        if opts.get("stamp")!=state["stamp"]:fail("Configuração alterada. Atualize a página.")
        if state["advanced"] and opts.get("replace") is not True:fail("Confirme a substituição da configuração personalizada.")
        cache=self.path(ids[-1])/"data"
        if cache.is_symlink() or not cache.is_dir() or (cache/cache_name(opts.get("list"))).is_symlink():fail("Cache inválido.")
        return filter_yaml(s,opts)

    def plan_policy(self,s,opts):
        self.rt.require()
        self.policy_check(s,opts)
        ids=[instance(s,k) for k in ("sing-box","blocky")]
        relay=instance(s,GUARD[s])
        if not self.records[relay].get("private_relay"):ids.insert(0,relay)
        ticket=secrets.token_urlsafe(24)
        if len(self.plans)>=20:self.plans.clear()
        self.plans[ticket]=dict(action="policy",scope=s,options=opts.copy(),ids=ids,revision=route_digest(self.db),expires=time.monotonic()+600)
        names=[DNS_PROVIDERS[x][0] for x in pool(opts)]
        notice=(("Automático · dois por consulta · " if opts.get("strategy")=="parallel_best" else "Aleatório · ")+", ".join(names) if opts.get("strategy") in ("random","parallel_best") else " → ".join(names))+". As configurações do Sing-box e Blocky serão salvas em backup e substituídas. A suíte continuará parada."
        if s in TUN_STACKS:notice+=" O túnel utiliza a política do Blocky, com cache e métricas durante a conexão."
        if relay in ids:notice+=" O transporte terá backup e deixará de publicar portas diretas. Use a entrada do Sing-box."
        if opts.get("reuse_hosts") is True:
            current=self.policy_state(s)
            if opts["list"] not in ("hosts","hagezi") or current.get("list")!=opts["list"] or not current.get("size"):
                fail("Lista local ausente. Salve a lista ampliada em Blocky.")
            notice+=" A lista local será mantida."
        elif opts["list"]=="hagezi":notice+=" HaGeZi Pro e TIF Mini serão baixadas do jsDelivr pela conexão atual e combinadas localmente."
        elif opts["list"]=="hosts":notice+=" A lista StevenBlack será baixada diretamente do GitHub pela conexão atual, fora do túnel."
        return dict(ticket=ticket,action="policy",items=ids,mode="DNS sobre HTTPS",images={},ports={},notice=notice)

    def save_policy(self,plan):
        s=plan["scope"];opts=plan["options"];ids=plan["ids"]
        self.rt.require()
        self.policy_check(s,opts)
        hosts=None
        if opts.get("reuse_hosts") is not True:
            if opts["list"]=="hosts":hosts=fetch_hosts()
            elif opts["list"]=="hagezi":hosts=fetch_hagezi()
        content=self.policy_check(s,opts)
        target={ids[-2]:guard_router(s,True) if self.records[ids[-2]].get("tunnel_only") else guard_router(s),ids[-1]:content}
        old={i:self.config(i) for i in ids}
        paths={i:self.path(i)/CATALOG[parse_instance(i)[1]]["config"] for i in ids}
        cache=self.path(ids[-1])/"data"/cache_name(opts["list"])
        if opts.get("reuse_hosts") is True and not regular(cache,MAX_HOSTS):fail("Lista de bloqueio vazia.")
        prev=regular(cache,MAX_HOSTS) if hosts and cache.exists() else None
        details=[i+" · backup "+self.backup(i) for i in ids]
        changed=[]
        def create(i):
            self.materialize(i,self.records[i])
            if self.records[i]["mode"]=="quadlet":
                self.rt.sc("daemon-reload");self.quad_verify(i)
        try:
            if hosts:atomic(cache,hosts)
            for i in ids:
                self.dematerialize(i);changed.append(i)
                if i in GUARD_RELAYS:
                    self.records[i]["private_relay"]=True
                    self.save()
                else:atomic(paths[i],target[i])
                create(i)
        except Exception as exc:
            errors=[]
            if hosts:
                try:
                    if prev is None:cache.unlink(missing_ok=True)
                    else:atomic(cache,prev)
                except Exception as e:errors.append(str(e))
            for i in reversed(changed):
                try:
                    if self.unitpath(i).exists() or self.rt.exists("container",self.name(i)):self.dematerialize(i)
                    if i in GUARD_RELAYS:
                        self.records[i].pop("private_relay",None)
                        self.save()
                    else:atomic(paths[i],old[i])
                    create(i)
                except Exception as e:
                    self.records[i]["incomplete"]=True;self.save();errors.append(i+" · "+str(e))
            fail(str(exc)+(" · restauração pendente · "+", ".join(errors) if errors else " · configuração anterior restaurada."))
        if hosts:details.append(str(hosts.count(b"\n"))+" domínios importados.")
        self.event("Filtro e upstreams atualizados · "+s)
        return dict(ok=True,message="Política salva. Conecte o perfil para usá-la.",details=details)

    def prepare_web(self,body):
        # Only process validated registry requests, then validate again under lock.
        sources={}
        while True:
            try:
                with self.exclusive():return self.prepare(body,sources)
            except PendingSources as pending:
                for key,tag,auto in pending.jobs:
                    try:spec=resolve_spec(key,tag)
                    except Problem as e:fail(CATALOG[key]["name"]+" · "+str(e))
                    sources[key,tag,auto]=(spec,psi_pin(spec["architecture"]) if auto else None)

    def prepare(self,body,sources=None):
        if not isinstance(body,dict):fail("Solicitação inválida.")
        if MAC and body.get("scope") in TUN_STACKS and body.get("action") in ("install","start","restart","repair","update"):
            fail("GuardVPN requer roteamento no host Linux. No macOS, escolha Aplicativos DNS.")
        if MAC and body.get("action") in DNS_ACTIONS+TUN_ACTIONS+("enable","disable"):
            fail("Integração do sistema disponível apenas no Linux.")
        if body.get("action") in DNS_ACTIONS:
            action=body["action"];j=self.dns_guard.load();info=None
            if action=="dns-use":
                if j:fail("Restaure o DNS anterior antes de selecionar outra stack.")
                scope,key=body.get("scope"),body.get("key")
                if not isinstance(scope,str) or not isinstance(key,str) or scope not in SCOPES or key not in SCOPES[scope]:fail("Entrada DNS inválida.")
                if scope in GUARD or scope in RETIRED_SCOPES:fail("Escolha um aplicativo DNS independente.")
                iid=instance(scope,key);info=self.dns_guard.preflight(iid)
                notice="Altera somente o DNS da conexão ativa (temporário), usa relay local UDP/TCP e testa a consulta pelo sistema. Não modifica perfil salvo, firewall, rotas ou privilégios. DNS próprio/DoH podem contornar. Em falha, tenta restaurar o DNS anterior."
            else:
                if not j:fail("Nenhuma sessão DNS Guard.")
                iid=j["iid"]
                if action=="dns-test" and j["phase"]!="active":fail("Restaure a sessão incompleta.")
                notice="Restaura somente o DNS anterior, sem parar as stacks." if action=="dns-stop" else "Verifica a stack e resolução pelo sistema. Em falha, tenta restaurar DNS anterior."
            ticket=secrets.token_urlsafe(24)
            self.plans={k:v for k,v in self.plans.items() if v["expires"]>time.monotonic()}
            if len(self.plans)>=20:self.plans.clear()
            self.plans[ticket]=dict(action=action,iid=iid,info=info,session=j["token"] if j else None,revision=route_digest(self.db),expires=time.monotonic()+600)
            return dict(ticket=ticket,action=action,items=[iid],mode="DNS Guard · temporário",images={},ports={iid:slots(*parse_instance(iid))},notice=notice)
        if self.dns_guard.load():fail("Restaure o DNS Guard antes de alterar aplicações ou rotas.")
        if body.get("action") in TUN_ACTIONS:
            action=body["action"];scope=body.get("scope")
            bridges=None
            j=self.tunnel.load()
            if action=="tun-start":
                if j:fail("Desconecte o túnel atual primeiro.")
                if not isinstance(scope,str) or scope not in TUN_CLIENTS or not self.tunnel.installed(scope):fail("Instale o perfil completo com Blocky.")
                opts=body.get("options",{})
                if not isinstance(opts,dict) or set(opts)-{"transport","bridges"}:fail("Opções de transporte inválidas.")
                transport=opts.get("transport","direct")
                if transport=="obfs4":
                    if scope!="proxy-arti":fail("Pontes são exclusivas do Arti.")
                    if not self.records["proxy-arti--arti"].get("lyrebird"):fail("Atualize a imagem Arti para incluir o Lyrebird.")
                    bridges=obfs4_bridges(opts["bridges"]) if "bridges" in opts else self.tunnel.arti_bridges()
                    if not bridges:fail("Adicione suas pontes obfs4 antes de conectar com Lyrebird.")
                elif transport!="direct" or "bridges" in opts:fail("Escolha um transporte válido.")
                if scope=="guardvpn":psiphon_config(self.config("guardvpn--psiphon"))
                self.ensure_no_legacy_listeners()
                egress=self.tunnel.preflight()
                notice="Ativa uma sessão experimental TCP com DNS virtual, Blocky e consultas DoH do perfil pelo transporte escolhido, usando cópias temporárias das imagens instaladas e Pasta dedicado. Configura somente perfil NM temporário. Não é kill switch: LAN, DNS fora do resolvedor, rotas específicas e falhas podem permitir saída direta; em falha ou encerramento, retorna à rede original. Não use para depender de anonimato."
                if scope==FX_SCOPE:notice+=" Firefox VPN: túnel transparente TCP (portas 80, 443, 8080 e 8443), conta Firefox/Mozilla obrigatória (gerencie em “Conta…”); o SOCKS5 interno não é publicado no host."
            else:
                if not j:fail("Nenhum túnel gerenciado.")
                scope=j["scope"];egress=None
                if action=="tun-test" and j["phase"]!="active":fail("Restaure a sessão incompleta.")
                notice="Remove apenas os recursos desta sessão. A conexão original volta a valer." if action=="tun-stop" else "Testa DNS virtual e HTTPS. Uma falha temporária na consulta externa permite repetir o teste. Falhas nas rotas ou no filtro acionam a recuperação."
            ticket=secrets.token_urlsafe(24)
            self.plans={k:v for k,v in self.plans.items() if v["expires"]>time.monotonic()}
            if len(self.plans)>=20:self.plans.clear()
            self.plans[ticket]=dict(action=action,scope=scope,ids=[],egress=egress,bridges=bridges,save_bridges=bool(action=="tun-start" and "bridges" in opts),session=j["uuid"] if j else None,revision=route_digest(self.db),expires=time.monotonic()+600)
            return dict(ticket=ticket,action=action,items=[scope],mode="TUN experimental",images={},ports={},notice=("Lyrebird · obfs4. " if bridges else "")+notice)


        action=body.get("action");scope=body.get("scope");key=body.get("key");options=body.get("options") or {}
        if not isinstance(options,dict) or not isinstance(scope,str) or scope not in SCOPES or (key is not None and (not isinstance(key,str) or key not in SCOPES[scope])):fail("Escopo inválido.")
        if action=="install" and key=="psiphon":
            scope,key="guardvpn",None
        if scope=="individual" and key is None:fail("Selecione um aplicativo.")
        check_action(scope,key,action)

        if action=="policy":return self.plan_policy(scope,options)
        if action not in ("install","start","stop","restart","enable","disable","remove","backup","update","rollback","config","test","purge","repair","clean"):fail("Operação inválida.")
        j=self.tunnel.load()
        if j:fail("Restaure o túnel antes de operações sobre as aplicações; o monitor precisa poder recuperar a rede.")
        if self.tunnel.fx_account_running():fail("Encerre o gerenciamento de conta do Firefox VPN (Conta… → Mais opções) antes de alterar as aplicações.")
        cap=self.rt.require()
        ids=[instance(scope,k) for k in (SCOPES[scope] if key is None else (key,))]
        choices=options.get("cleanup",[])
        if not isinstance(choices,list) or any(x not in ("data","backups","images","network") for x in choices):fail("Seleção de limpeza inválida.")
        if choices:
            consent=dict(action=action,scope=scope,key=key,cleanup=choices)
            if action not in ("remove","clean") or (options.get("confirmation")!="APAGAR" and options.get("consent")!=consent):
                fail("Confirme os itens que deseja apagar.")
        if action=="clean":
            if not choices or len(ids)!=1 or ids[0] in self.records:fail("Selecione uma instância desinstalada e os resíduos.")
            if self.rt.exists("container",self.name(ids[0])) or os.path.lexists(self.unitpath(ids[0])):fail("Instância ainda presente.")
        elif action=="purge":
            if len(ids)!=1 or ids[0] in self.records or not self.path(ids[0]).is_dir() or self.path(ids[0]).is_symlink():fail("Dados de instalação removida não encontrados.")
            if options.get("confirmation")!="APAGAR "+ids[0]:fail("Confirmação de remoção de dados incorreta.")
            if self.rt.exists("container",self.name(ids[0])) or self.unitpath(ids[0]).exists():fail("Recursos OCI ainda existem. Remova-os primeiro.")
            action="clean";choices=["data"]
        elif action=="install":ids=[i for i in ids if i not in self.records]
        elif action in ("start","restart","enable","test","repair") and any(i not in self.records for i in ids):fail("Instale todos os componentes solicitados primeiro.")
        else:ids=[i for i in ids if i in self.records]
        if not ids:fail("Nenhuma instância aplicável.")
        if any(i in self.records and self.records[i].get("mode")=="quadlet" for i in ids) and not cap["quadlet"]:fail("Sessão Quadlet indisponível.")
        if action in ("enable","disable") and any(self.records[i]["mode"]!="quadlet" for i in ids):fail("Inicialização automática requer Quadlet de usuário.")
        if action in ("config","rollback") and len(ids)!=1:fail("Selecione um componente.")
        ps={}
        for k in ("tag","commit","checksum","config","backup","confirmation","mode"):
            if k in options:
                v=options[k]
                if not isinstance(v,str) or len(v)>256000:fail("Parâmetro inválido.")
                ps[k]=v
        install_note=""
        if action=="install" and scope in GUARD and instance(scope,"blocky") in ids and not (self.path(instance(scope,"blocky"))/CATALOG["blocky"]["config"]).exists():
            if options.get("expanded") is True:
                ps["expanded"]=True
                install_note+=" Pela conexão atual, o instalador tentará HaGeZi via jsDelivr, depois StevenBlack via GitHub. Se ambas falharem, usará a lista básica."
        images={}
        if action in ("install","update"):
            tags=options.get("tags",{})
            if not isinstance(tags,dict) or any(k not in SCOPES[scope] or not isinstance(v,str) or not TAG.fullmatch(v) for k,v in tags.items()):
                fail("Tags inválidas para esta stack.")
            if ps.get("tag") and tags:fail("Selecione apenas uma forma de informar tags.")
            if ps.get("tag") and len(ids)!=1:fail("Selecione uma aplicação para informar outra tag.")
            if sources is not None:
                jobs=[]
                for iid in ids:
                    _,part=parse_instance(iid)
                    job=(part,tags.get(part,ps.get("tag")),part=="psiphon" and "commit" not in ps and "checksum" not in ps)
                    if job not in sources:jobs.append(job)
                if jobs:raise PendingSources(jobs)
            for i in ids:
                s,k=parse_instance(i);cat=CATALOG[k]
                if action=="install":
                    if self.rt.exists("container",self.name(i)) or self.unitpath(i).exists():fail("Recurso com o mesmo nome está presente fora do inventário.")
                    if s not in TUN_STACKS:port_check(slots(s,k))
                if action=="update" and self.running(i):fail("Pare as aplicações antes de atualizar.")
                if k=="psiphon":
                    manual="commit" in ps or "checksum" in ps
                    if manual and (not re.fullmatch("[0-9a-f]{40}",ps.get("commit","")) or not HEX.fullmatch(ps.get("checksum",""))):
                        fail("Informe a revisão e o SHA-256 juntos ou deixe ambos vazios.")
                    existing=self.path(i)/cat["config"]
                    if existing.exists():
                        cfg=regular(existing,256000).decode()
                        origin="Configuração local preservada."
                    elif action=="update":fail("Configuração Psiphon ausente. Repare o perfil antes de atualizar.")
                    elif ps.get("config"):
                        cfg=ps["config"]
                        origin="Configuração personalizada."
                    else:
                        cfg=default_config(s,k)
                        origin="Perfil público da comunidade com lista de servidores via Amazon S3."
                    validate_config(k,cfg)
                    if action=="install":
                        psiphon_config(cfg)
                        ps["config"]=cfg
                tag=tags.get(k,ps.get("tag"))
                auto=k=="psiphon" and not manual
                try:images[i]=resolve_spec(k,tag) if sources is None else dict(sources[k,tag,auto][0])
                except Problem as e:fail(cat["name"]+" · "+str(e)+(" Informe uma tag publicada para dispensar a consulta de versão." if "github.com" in str(e) else ""))
                if k=="digitdns" and not tool("cosign"):
                    images[i]["signature"]="Cosign ausente. Assinatura do DigitDNS não verificada."
                    install_note+=" Cosign ausente. Assinatura do DigitDNS não verificada."
                if k=="psiphon":
                    if not manual:ps.update(psi_pin(images[i]["architecture"]) if sources is None else sources[k,tag,auto][1])
                    install_note+=" Psiphon · "+origin+(" Revisão manual." if manual else " Binário candidato de Psiphon-Labs. SHA-256 calculado localmente, sem assinatura independente.")
                    images[i]["signature"]+=" Psiphon · "+ps["commit"]+" · SHA-256 "+ps["checksum"]
                if k=="firefoxvpn":
                    install_note+=" Firefox VPN · imagem oficial fixada por tag/digest; conta Firefox/Mozilla obrigatória, gerenciada em “Conta…”."








        if action=="repair":
            ids=[i for i in ids if self.needs_repair(i,self.owned(i))]
            if not ids:fail("Nenhum componente parado precisa de reparação.")
        if action in ("remove","backup","rollback","config","repair") and any(self.running(i) for i in ids):fail("Pare os componentes antes desta operação.")
        if action in ("remove","update","rollback","config","repair") and scope!="individual":
            if any(self.running(other) for other in self.records if self.records[other]["scope"]==scope):
                fail("Pare a stack inteira antes desta alteração.")
        if action=="remove" and key and scope!="individual":
            later=SCOPES[scope][SCOPES[scope].index(key)+1:]
            if any(instance(scope,k) in self.records for k in later):fail("Desinstale a stack inteira ou remova os dependentes primeiro.")
        if action=="config":
            k=parse_instance(ids[0])[1]
            if not CATALOG[k]["config"]:fail("Configure no painel próprio da aplicação.")
            validate_config(k,ps.get("config",""))
            if k=="blocky" and scope in GUARD:
                import yaml
                tun_blocky(ps["config"])
                if yaml.safe_load(ps["config"])["blocking"].get("blockType")!="zeroIP":
                    fail("Use blockType: zeroIP no YAML do túnel.")
        if action=="rollback":
            if ps.get("backup") not in self.backups_for(ids[0]):fail("Backup não encontrado.")
        if action=="start":
            for i in ids:
                if not self.running(i):port_check([] if self.records[i].get("private_relay") else self.records[i]["ports"])
        mode="quadlet" if cap["quadlet"] else "manual"
        if scope in TUN_STACKS:mode="manual"
        elif action=="install":
            modes={r["mode"] for r in self.records.values() if scope!="individual" and r["scope"]==scope}
            if len(modes)>1:fail("Stack com backends divergentes.")
            requested=ps.get("mode","auto")
            if requested not in ("auto","quadlet","manual"):fail("Backend inválido.")
            if modes:
                mode=next(iter(modes))
                if requested not in ("auto",mode):fail("Use o mesmo backend dos demais componentes da stack.")
            elif requested!="auto":mode=requested
            if mode=="quadlet" and not cap["quadlet"]:fail("Quadlet indisponível. Selecione modo manual.")


        plan=dict(action=action,ids=ids,images=images,options=ps,mode=mode,revision=hashlib.sha256(json.dumps(self.db,sort_keys=True).encode()).hexdigest(),expires=time.monotonic()+600)
        if action in ("remove","clean"):
            if scope=="individual" and not key:fail("Selecione uma aplicação.")
            if self.affecting_session(ids):fail("Restaure o proxy GNOME com --restore-proxy antes de remover.")
            plan["clean"]=self.clean_plan(ids,sorted(set(choices)))
        if action in ("stop","remove","update","rollback","config","repair") and self.affecting_session(ids):
            if action!="stop":fail("Restaure as preferências GNOME com --restore-proxy antes de alterar este componente.")
            stamp,_=self.session_proxy.prepare("proxy-local")
            plan["restore_session"]=stamp

        ticket=secrets.token_urlsafe(24)
        self.plans={k:v for k,v in self.plans.items() if v["expires"]>time.monotonic()}
        if len(self.plans)>=20:self.plans.clear()
        self.plans[ticket]=plan
        return dict(ticket=ticket,action=action,items=ids,mode=mode,images=images,ports={} if scope in TUN_STACKS else {i:slots(*parse_instance(i)) for i in ids},notice=(("Remover componentes. " if action=="remove" else "Limpar resíduos. ")+plan["clean"]["note"] if plan.get("clean") else self.notice(action))+install_note+(" As preferências GNOME anteriores serão restauradas antes da parada do proxy selecionado." if plan.get("restore_session") else ""))
    @staticmethod
    def notice(action):
        return {
            "start":"Inicia os serviços. Se o perfil Arti antigo ou contêiner pessoal parado estiver ausente, repara com imagem e dados existentes, sem reinstalação.",
            "repair":"Reconstrói recursos próprios parados e migra Arti para UID não root no contêiner, preservando dados, imagens, portas e configuração.",
            "install":"Instala imagens por digest e prepara serviços pessoais. Não inicia nem altera o DNS global. Builds usam repositórios assinados dentro de contêineres.",
            "remove":"Remove contêineres e Quadlets próprios. Configuração, dados, rede e imagens são preservados.",
            "update":"Requer serviço parado. Cria backup consistente e troca a imagem. A versão anterior permanece disponível para reversão.",
            "rollback":"Requer serviço parado. Restaura imagem e dados do backup selecionado. Faz backup do estado atual antes.",
            "enable":"Ativa no próximo início da sessão. Boot antes do login depende de linger já configurado. Não modifica linger.",
            "disable":"Retira a inicialização automática sem parar os processos.",
            "config":"Salva configuração após validação de sintaxe suportada. Cria backup. O teste funcional ocorre depois de iniciar.",
            "test":"Envia consultas DNS e verifica TLS via SOCKS em example.org, quando aplicável. Painéis: verificação da porta. Não altera o host.",
            "backup":"Cria cópia local consistente dos arquivos e versões. Não remove dados.",
            "purge":"Apaga os dados locais da instância já desinstalada. As cópias de backup e imagens permanecem.",
        }.get(action,"A operação afeta somente os componentes selecionados.")
    def fetch_tracked(self,iid,spec,key,options,tmp):
        # Only claim images absent from the entire local store before this fetch.
        before=None
        if hasattr(self.rt,"image_inventory"):
            before=self.rt.image_inventory()
        result=self.rt.fetch(spec,key,self.owner,options,tmp)
        if before is not None:
            for ref in dict.fromkeys((result,spec["ref"])):
                obj=self.rt.inspect("image",ref)
                if not obj:continue
                image=as_id(obj["Id"])
                ledger=self.db.setdefault("acquired",{})
                if image not in before:
                    ledger[image]=dict(users=[],tags=sorted(obj.get("RepoTags") or []),
                                       created=obj.get("Created"),ref=ref)
                if image in ledger and iid not in ledger[image]["users"]:
                    ledger[image]["users"].append(iid)
            self.save()
        return result

    def leftovers(self):
        out=[]
        for scope,keys in SCOPES.items():
            for key in keys:
                i=instance(scope,key)
                if i in self.records:continue
                bits=[]
                if self.path(i).is_dir():bits.append("dados")
                if (self.backups/i).is_dir():bits.append("backups")
                if any(i in a["users"] and not set(a["users"]).intersection(self.records) for a in self.db.get("acquired",{}).values()):bits.append("imagens registradas")
                if i in self.db.get("retained_networks",{}).get(self.netname(scope,key),[]):bits.append("rede registrada")
                if bits:out.append(dict(iid=i,scope=scope,key=key,resources=bits))
        return out

    def tree_info(self,path):
        if path.parent not in (self.items,self.backups) or path.parent.is_symlink() or self.root.is_symlink():
            fail("Diretório de limpeza inválido.")
        if path.is_symlink():fail("Link simbólico na raiz da instância.")
        if not path.exists():return None
        if not path.is_dir() or not shutil.rmtree.avoids_symlink_attacks:fail("Remoção segura indisponível.")
        root=path.resolve()
        if MAC:
            for line in run(["/sbin/mount"]).stdout.splitlines():
                if " on " not in line or " (" not in line:fail("Montagens não reconhecidas.")
                mount=Path(line.split(" on ",1)[1].rsplit(" (",1)[0])
                if root==mount or root in mount.parents:fail("Há uma montagem em "+str(path))
        for line in ([] if MAC else Path("/proc/self/mountinfo").read_text().splitlines()):
            mount=Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),line.split()[4]))
            if root==mount or root in mount.parents:fail("Há uma montagem em "+str(path))
        h=hashlib.sha256();size=0
        def visit(p):
            nonlocal size
            st=p.lstat()
            if st.st_dev!=path.parent.stat().st_dev:fail("Volume externo detectado.")
            h.update(repr((str(p),st.st_dev,st.st_ino,st.st_ctime_ns,st.st_size)).encode())
            if st.st_nlink==1:size+=st.st_blocks*512
            if stat.S_ISDIR(st.st_mode):
                for child in sorted(p.iterdir()):visit(child)
        visit(path)
        return (h.hexdigest(),size)

    def clean_plan(self,ids,choices):
        paths={};nets={};images={};kept=set();total=0
        if not choices:return None
        others={i:r for i,r in self.records.items() if i not in ids}
        protected={as_id(r["image_id"]) for r in others.values()}
        if "images" in choices:
            for d in self.backups.iterdir():
                if "backups" in choices and d.name in ids:continue
                if d.name==".DS_Store" and not d.is_symlink() and d.is_file():continue
                if d.is_symlink() or not d.is_dir():fail("Backup não reconhecido. Desmarque imagens.")
                for b in d.iterdir():
                    if b.name==".DS_Store" and not b.is_symlink() and b.is_file():continue
                    if b.is_symlink() or not b.is_dir() or not STAMP.fullmatch(b.name):fail("Backup não reconhecido. Desmarque imagens.")
                    try:protected.add(as_id(read_json(regular(b/"record.json").decode())["image_id"]))
                    except (OSError,Problem,KeyError,TypeError,AttributeError,UnicodeError):
                        fail("Backup incompleto ou inválido em "+d.name+"/"+b.name+". Desmarque imagens para preservar os arquivos.")
        for i in ids:
            s,k=parse_instance(i)
            for what,path in (("data",self.path(i)),("backups",self.backups/i)):
                if what not in choices:continue
                info=self.tree_info(path)
                if info:
                    paths[(what,i)]=info;total+=info[1]
            name=self.netname(s,k)
            if "network" in choices:
                if any(self.netname(*parse_instance(x))==name for x in others):
                    kept.add(name+" compartilhada")
                elif name not in nets and (net:=self.rt.inspect("network",name)):
                    self.verify_net(s,k,n=net)
                    ident=net.get("id") or net.get("ID")
                    if ident and HEX.fullmatch(ident):nets[name]=(ident,s,k)
                    else:kept.add(name+" sem ID verificável")
            if "images" in choices and i in self.records and as_id(self.records[i]["image_id"]) not in self.db.get("acquired",{}):
                kept.add(i+" · imagem preexistente ou de origem incerta")
        if "images" in choices:
            for image,meta in self.db.get("acquired",{}).items():
                if not set(ids).intersection(meta["users"]):continue
                as_id(image)
                obj=self.rt.inspect("image",image)
                if not obj:continue
                if (image in protected or set(others).intersection(meta["users"]) or
                    sorted(obj.get("RepoTags") or [])!=meta["tags"] or obj.get("Created")!=meta["created"] or
                    len(meta["tags"])>1 or as_id(obj["Id"])!=image):
                    kept.add(image[:12]+" · compartilhada, alterada ou usada em backup")
                else:images[image]=meta["ref"]
        # Guard bind mounts even if the other container is stopped.
        if (paths or images or nets) and hasattr(self.rt,"image_inventory"):
            for cid in self.rt.pm("ps","-aq","--no-trunc").stdout.split():
                c=self.rt.inspect("container",as_id(cid))
                if not c:continue
                if any(i in self.records and c.get("Name","").lstrip("/")==self.name(i) and self.owned(i,c) for i in ids):continue
                if c.get("Image"):
                    image=as_id(c["Image"])
                    if image in images:
                        images.pop(image);kept.add(image[:12]+" · outro contêiner")
                for name in ((c.get("NetworkSettings") or {}).get("Networks") or {}):
                    if name in nets:
                        nets.pop(name);kept.add(name+" · outro contêiner")
                for mount in c.get("Mounts") or []:
                    if not mount.get("Source"):continue
                    src=Path(mount["Source"]).resolve()
                    for what,i in paths:
                        p=((self.items if what=="data" else self.backups)/i).resolve()
                        if src==p or src in p.parents or p in src.parents:fail("Diretório compartilhado com outro contêiner. Desmarque dados ou backups.")
        labels={"data":"dados e configurações","images":"imagens exclusivas","backups":"backups","network":"redes exclusivas"}
        note="Seleção — "+", ".join(labels[x] for x in sorted(choices))+". Espaço local estimado — "+str(total)+" bytes, sem camadas OCI. "
        note+="Redes — "+(", ".join(nets) or "nenhuma")+". Imagens candidatas — "+(", ".join(x[:12] for x in images) or "nenhuma")+". "
        note+="Preservados — "+", ".join(sorted(kept)+[v for k,v in labels.items() if k not in choices]+["pacotes do sistema e ambiente Python"])+". Recursos em uso permanecem."
        return dict(paths=paths,nets=nets,images=images,note=note,choices=choices)

    def finish_clean(self,ids,clean,details):
        for i in ids:
            if i in self.records or self.rt.exists("container",self.name(i)) or os.path.lexists(self.unitpath(i)):
                fail("Instância ainda presente — "+i)
        if not clean:
            details.append("Serviços removidos. Dados, backups, redes e imagens mantidos.")
            return
        fresh=self.clean_plan(ids,clean["choices"])
        for field in ("paths","nets","images"):
            if fresh[field]!=clean[field]:fail("Recursos mudaram após a desinstalação. Revise em Manutenção.")
        for (what,i),stamp in clean["paths"].items():
            p=(self.items if what=="data" else self.backups)/i
            if self.tree_info(p)!=stamp:fail("Arquivos alterados. Revise a limpeza em Manutenção.")
            shutil.rmtree(p)
            if os.path.lexists(p):fail("Diretório ainda presente — "+str(p))
            details.append("Removido · "+str(p))
        for name,(ident,s,k) in clean["nets"].items():
            self.verify_net(s,k)
            obj=self.rt.inspect("network",name)
            if (obj.get("id") or obj.get("ID"))!=ident:fail("Rede substituída.")
            self.rt.pm("network","rm",ident,check=False)
            if self.rt.exists("network",name):details.append("Rede preservada · "+name+" (em uso ou remoção recusada)")
            else:
                self.db.get("retained_networks",{}).pop(name,None);self.save()
                details.append("Rede removida · "+name)
        for image in clean["images"]:
            obj=self.rt.inspect("image",image)
            meta=self.db["acquired"][image]
            if obj and (obj.get("Created")!=meta["created"] or sorted(obj.get("RepoTags") or [])!=meta["tags"] or as_id(obj["Id"])!=image):
                fail("Imagem alterada. Revise o plano.")
            if obj:self.rt.pm("image","rm","--no-prune",image,check=False)
            if self.rt.exists("image",image):details.append("Imagem preservada · "+image[:12]+" (em uso ou remoção recusada)")
            else:
                del self.db["acquired"][image];self.save()
                details.append("Imagem removida · "+image[:12])
        for i in ids:
            for p in (self.path(i),self.backups/i):
                if p.exists():details.append("Mantido · "+str(p))

    def add(self,iid,spec,options,mode):
        scope,key=parse_instance(iid);d=self.path(iid)
        if scope not in TUN_STACKS:self.verify_net(scope,key,True)
        # Preserve previous configuration on reinstall; no implicit reset.
        private_dir(d);private_dir(d/"data")
        conf=CATALOG[key]["config"]
        if conf:
            p=d/conf
            if not p.exists():
                content=options.get("config") if key=="psiphon" else default_config(scope,key)
                if key=="blocky" and scope in GUARD and options.get("hosts_data"):
                    mode_list=options.get("hosts_mode","hosts")
                    atomic(d/"data"/cache_name(mode_list),options["hosts_data"])
                    content=filter_yaml(scope,dict(default_filter(mode_list),strategy="parallel_best",ttl=120,limit=250000,prefetch=True))
                atomic(p,content)
            validate_config(key,regular(p,256000).decode())
        with tempfile.TemporaryDirectory(prefix="build-",dir=self.root) as tmp:
            image_id=self.fetch_tracked(iid,spec,key,options,Path(tmp))
        row=dict(scope=scope,key=key,mode=mode,image_id=image_id,source=spec,source_options={k:options[k] for k in ("commit","checksum") if key=="psiphon" and k in options},ports=slots(scope,key),autostart=False)
        if scope in TUN_STACKS:row["tunnel_only"]=True
        if iid in GUARD_RELAYS:row["private_relay"]=True
        if key=="arti":row.update(runtime_profile=ARTI_PROFILE,lyrebird=True)
        self.records[iid]=row;self.save()
        try:self.materialize(iid,row)
        except Exception:
            # Record an incomplete install to allow explicit cleanup/repair,
            # accurately reporting the error instead of claiming success.
            row["incomplete"]=True;self.save();raise
    def change_quadlet(self,iid):
        self.quad_verify(iid)
    def legacy_arti(self,row):
        return row.get("key")=="arti" and row.get("runtime_profile")!=ARTI_PROFILE
    def needs_repair(self,iid,p):
        row=self.records[iid]
        if row.get("tunnel_only"):return False
        return (not row.get("incomplete") and not (p and p.get("State",{}).get("Running")) and
                (self.legacy_arti(row) or (row["mode"]=="manual" and not p) or
                 (row["mode"]=="quadlet" and not self.unitpath(iid).exists())))
    def unit_info(self,iid):
        r=self.rt.sc("show",self.unit(iid),"--property=SourcePath,LoadState,FragmentPath,DropInPaths,ActiveState,SubState,Result,ExecMainStatus",check=False)
        props=dict(x.split("=",1) for x in r.stdout.splitlines() if "=" in x)
        if props.get("DropInPaths") or (props.get("LoadState")=="loaded" and props.get("SourcePath")!=str(self.unitpath(iid))):
            fail("Unidade externa ou sobreposta; operação bloqueada.")
        return props
    def repair(self,iid):
        row=self.records[iid]
        if row.get("incomplete"):fail("Instalação marcada incompleta; preserve os dados e use o fluxo de desinstalação/reinstalação.")
        p=self.owned(iid)
        if p and p.get("State",{}).get("Running"):fail("Pare a instância e os dependentes antes de reparar.")
        if not self.needs_repair(iid,p):return "Perfil já consistente."
        if not self.rt.exists("image",row["image_id"]):fail("Imagem local ausente. Não será baixada implicitamente; reinstale a instância preservando seus dados.")
        conf=CATALOG[row["key"]]["config"]
        if conf:
            active_config=regular(self.path(iid)/conf,256000).decode()
            validate_config(row["key"],active_config)
            if row["key"]=="blocky" and row["scope"] in GUARD:tun_blocky(active_config)
        new=row.copy()
        if self.legacy_arti(row):new["runtime_profile"]=ARTI_PROFILE
        self.verify_net(row["scope"],row["key"],True)
        if row["mode"]=="manual":
            if p:self.rt.pm("rm",as_id(p["Id"]))
            new.pop("container_id",None)
            self.records[iid]=new;self.save()
            # Preserve the record and all files if recreation fails. It will
            # remain repairable through the same explicit action.
            self.materialize(iid,new)
        else:
            path=self.unitpath(iid)
            before=regular(path).decode() if path.exists() or path.is_symlink() else None
            previous=self.expected_quadlet(iid,row)
            target=self.expected_quadlet(iid,new)
            if before not in (None,previous,target):fail("Quadlet modificado externamente; reparação recusada.")
            props=self.unit_info(iid)
            if before is None and props.get("ActiveState") not in ("inactive","failed",None):
                fail("Quadlet ausente com serviço ativo; pare e investigue antes de reparar.")
            if before is not None:
                # Cancel a restart loop only for the verified, own definition.
                if props.get("LoadState")!="loaded":
                    self.rt.sc("daemon-reload")
                    props=self.unit_info(iid)
                if props.get("LoadState")!="loaded" or props.get("SourcePath")!=str(path):
                    fail("Não foi possível identificar a unidade própria.")
                self.rt.sc("stop",self.unit(iid),timeout=70)
            left=self.owned(iid)
            if left:
                if left.get("State",{}).get("Running"):fail("Contêiner continua em execução.")
                self.rt.pm("rm",as_id(left["Id"]))
            try:
                self.quad_dir()
                # The old/new deterministic definitions are the only accepted
                # profiles; a crash between writes is safe to resume.
                if before is None and (path.exists() or path.is_symlink()):fail("Arquivo Quadlet apareceu durante a reparação.")
                if before is not None and regular(path).decode()!=before:fail("Quadlet mudou durante a reparação.")
                atomic(path,target)
                self.records[iid]=new;self.save()
                self.rt.sc("daemon-reload");self.quad_verify(iid)
            except Exception as e:
                try:
                    if path.exists() and regular(path).decode()==target:
                        if before is None:path.unlink()
                        else:atomic(path,before)
                    self.records[iid]=row;self.save()
                    self.rt.sc("daemon-reload",check=False)
                except Exception as restore:fail("Reparação interrompida; dados preservados. "+str(e)+"; "+str(restore))
                raise
        return "Perfil reconstruído com a imagem local e os dados existentes."
    def start_diagnostic(self,iid,error):
        parts=[str(error)]
        try:
            if self.records[iid]["mode"]=="quadlet":
                props=self.unit_info(iid)
                parts.append("systemd: "+", ".join(k+"="+v for k,v in props.items() if k in ("ActiveState","SubState","Result","ExecMainStatus")))
        except Exception as e:parts.append(str(e))
        try:
            logs=self.logs(iid)
            if logs and logs!="Sem registros disponíveis.":parts.append(logs[-3000:])
        except Exception as e:parts.append("Logs indisponíveis: "+str(e))
        # Prevent a failed Quadlet from retrying indefinitely after an
        # explicit start failed. Do not stop an unverified/foreign unit.
        if self.records[iid]["mode"]=="quadlet":
            try:self.quad_verify(iid);self.rt.sc("stop",self.unit(iid),timeout=70)
            except Exception as e:parts.append("Não foi possível parar tentativas: "+str(e))
        return "\n".join(parts)
    def await_started(self,iid):
        stable=0;previous=None
        for _ in range(12):
            p=self.owned(iid)
            if p and p.get("State",{}).get("Running"):
                cid=as_id(p["Id"]);stable=stable+1 if cid==previous else 1;previous=cid
                if stable>=3:return
            else:stable=0;previous=None
            time.sleep(.5)
        fail("Contêiner não permaneceu em execução. Consulte o diagnóstico abaixo.")
    def start(self,iid):
        row=self.records[iid]
        check_action(row["scope"],row["key"],"start")
        if row.get("incomplete"):fail("Instalação incompleta; remova os recursos próprios e instale novamente.")
        p=self.owned(iid)
        if p and p.get("State",{}).get("Running"):return
        if row["scope"]!="individual":
            dependencies=SCOPES[row["scope"]][:SCOPES[row["scope"]].index(row["key"])]
            for upstream in dependencies:
                other=instance(row["scope"],upstream)
                if other not in self.records or self.records[other].get("incomplete"):fail("Dependência da stack não instalada: "+upstream)
                if not self.running(other):fail("Inicie primeiro a dependência "+upstream+" ou use Iniciar stack.")
                if self.records[other]["mode"]=="quadlet":self.quad_verify(other)
        if self.needs_repair(iid,p):
            self.repair(iid);row=self.records[iid]
            self.event("Perfil reparado · "+iid)
        self.verify_net(row["scope"],row["key"]);port_check([] if row.get("private_relay") else row["ports"])
        conf=CATALOG[row["key"]]["config"]
        if conf:
            active_config=regular(self.path(iid)/conf,256000).decode()
            validate_config(row["key"],active_config)
            if row["key"]=="blocky" and row["scope"] in GUARD:tun_blocky(active_config)
        try:
            if row["mode"]=="quadlet":
                self.quad_verify(iid);self.rt.sc("start",self.unit(iid),timeout=200)
            else:
                p=self.owned(iid)
                if not p:fail("Contêiner pessoal ausente. Selecione Reparar.")
                self.rt.pm("start",as_id(p["Id"]),timeout=90)
            self.await_started(iid)
        except (Problem,OSError) as e:fail(self.start_diagnostic(iid,e))
    def stop(self,iid):
        row=self.records[iid]
        p=self.owned(iid)
        if row["mode"]=="quadlet":
            self.quad_verify(iid);self.rt.sc("stop",self.unit(iid),timeout=70)
        elif p and (p.get("State") or {}).get("Running"):
            self.rt.pm("stop","--time","15",as_id(p["Id"]),timeout=60)
        if self.running(iid):fail("Processo ainda ativo.")
    def regenerate(self,iid,new):
        old=self.records[iid].copy()
        if old["mode"]!=new["mode"]:fail("Não converta backend durante uma atualização.")
        self.dematerialize(iid)
        self.records[iid]=new;self.save()
        try:
            self.materialize(iid,new)
            if new["mode"]=="quadlet":
                self.rt.sc("daemon-reload");self.quad_verify(iid)
        except Exception as exc:
            # Best-effort recovery of the exact previous image and generated definition.
            try:
                if new["mode"]=="quadlet" and self.unitpath(iid).exists() and regular(self.unitpath(iid)).decode()==self.expected_quadlet(iid,new):
                    self.unitpath(iid).unlink()
                p=self.owned(iid)
                if p:self.rt.pm("rm",as_id(p["Id"]))
                self.records[iid]=old;self.save();self.materialize(iid,old)
                if old["mode"]=="quadlet":self.rt.sc("daemon-reload");self.quad_verify(iid)
            except Exception as recovery:
                self.records[iid]["incomplete"]=True;self.save()
                fail(f"Alteração falhou e recuperação exige atenção: {exc}; {recovery}")
            raise
    def restore(self,iid,bid):
        path=self.backups/iid/bid
        old=read_json(regular(path/"record.json").decode())
        scope,key=parse_instance(iid)
        if old.get("scope")!=scope or old.get("key")!=key or old.get("ports")!=slots(scope,key) or not digest(old.get("image_id")):fail("Backup incompatível.")
        if not self.rt.exists("image",old["image_id"]):fail("Imagem do backup não está mais disponível localmente.")
        self.backup(iid)
        row=self.records[iid];d=self.path(iid);oldmode=row["mode"]
        # Stage and validate before touching live data.
        staged=self.items/(".restore-"+secrets.token_hex(6))
        if staged.exists() or staged.is_symlink():fail("Destino temporário já existe.")
        try:copy_tree(path/"files",staged)
        except BaseException:
            if staged.is_dir() and not staged.is_symlink():shutil.rmtree(staged)
            raise
        aside=self.items/(".previous-"+secrets.token_hex(6))
        try:
            self.dematerialize(iid)
            os.replace(d,aside);os.replace(staged,d)
            new={**old,"mode":oldmode,"autostart":row["autostart"]}
            new.pop("incomplete",None)
            self.records[iid]=new;self.save()
            self.materialize(iid,new)
            if oldmode=="quadlet":self.rt.sc("daemon-reload");self.quad_verify(iid)
        except Exception as err:
            try:
                if aside.exists():
                    current=self.records[iid]
                    if oldmode=="quadlet" and self.unitpath(iid).exists():
                        if regular(self.unitpath(iid)).decode()!=self.expected_quadlet(iid,current):fail("Quadlet modificado durante a restauração.")
                        self.unitpath(iid).unlink();self.rt.sc("daemon-reload",check=False)
                    current_container=self.owned(iid)
                    if current_container:self.rt.pm("rm",as_id(current_container["Id"]))
                    failed=self.items/(".failed-restore-"+secrets.token_hex(6))
                    if d.exists():os.replace(d,failed)
                    os.replace(aside,d)
                    self.records[iid]=row;self.save()
                    self.materialize(iid,row)
                    if oldmode=="quadlet":self.rt.sc("daemon-reload");self.quad_verify(iid)
                    fail("Restauração falhou; instalação original recuperada. "+str(err))
            except Problem as recover:
                if str(recover).startswith("Restauração falhou;"):raise
                self.records[iid]["incomplete"]=True;self.save()
                fail(f"Restauração interrompida. Cópias preservadas em {self.items}: {recover}")
            except Exception as recover:
                self.records[iid]["incomplete"]=True;self.save()
                fail(f"Restauração interrompida. Cópias preservadas em {self.items}: {recover}")
            fail(f"Restauração interrompida antes de substituir dados: {err}")
        finally:
            if staged.is_dir() and not staged.is_symlink():shutil.rmtree(staged)
        shutil.rmtree(aside)
    def ensure_no_legacy_listeners(self):
        for iid,row in self.records.items():
            if row["scope"] in GUARD or retired(row["scope"],row["key"]):
                if row.get("autostart") or self.running(iid):
                    fail("Pare a suíte Psiphon ou os serviços antigos e desative o início no login em Serviços antes de conectar.")
    def execute(self,ticket):
        plan=self.plans.pop(ticket,None)
        if not plan or plan["expires"]<time.monotonic():fail("Plano expirado. Prepare novamente.")
        if plan["revision"]!=hashlib.sha256(json.dumps(self.db,sort_keys=True).encode()).hexdigest():fail("Inventário mudou após a confirmação. Prepare novamente.")
        action=plan["action"]
        if action=="policy":
            try:return self.save_policy(plan)
            except Exception as e:return dict(ok=False,message=str(e),details=[])
        if action in DNS_ACTIONS:
            j=self.dns_guard.load()
            if (j["token"] if j else None)!=plan["session"]:fail("Sessão DNS mudou após a confirmação.")
            try:
                if action=="dns-use":msg=self.dns_guard.start(plan["iid"],plan["info"])
                elif action=="dns-stop":msg=self.dns_guard.stop()
                else:
                    try:msg=self.dns_guard.test(j)
                    except Exception as e:msg=self.dns_guard.stop();fail(str(e)+"; "+msg)
                self.event(action+" · "+plan["iid"])
                return dict(ok=True,message=msg,details=[])
            except (Problem,OSError,ValueError,TypeError,KeyError) as e:return dict(ok=False,message=str(e),details=[])
        if self.dns_guard.load():fail("Restaure o DNS Guard antes de alterar aplicações ou rotas.")
        if action in TUN_ACTIONS:
            j=self.tunnel.load()
            if (j["uuid"] if j else None)!=plan["session"]:fail("Sessão TUN mudou após a confirmação.")
            try:
                if action=="tun-start":
                    self.ensure_no_legacy_listeners()
                    if plan.get("save_bridges"):self.tunnel.save_arti_bridges(plan["bridges"])
                    msg=self.tunnel.start(plan["scope"],plan["egress"],bridges=plan["bridges"]) if plan["bridges"] else self.tunnel.start(plan["scope"],plan["egress"])
                elif action=="tun-stop":msg=self.tunnel.stop()
                else:
                    try:msg=self.tunnel.diagnose(j)
                    except Problem as exc:
                        self.event(action+" · "+plan["scope"]+" · "+("inconclusivo" if isinstance(exc,Inconclusive) else "falhou"))
                        raise
                self.event(action+" · "+plan["scope"])
                return dict(ok=True,message=msg,details=[])
            except (Problem,OSError,ValueError,TypeError) as e:return dict(ok=False,message=str(e),details=[])

        cap=self.rt.require();ids=plan["ids"];opts=plan["options"]
        for iid in ids:
            scope,key=parse_instance(iid)
            check_action(scope,None if action=="install" and scope in GUARD else key,action)
        j=self.tunnel.load()
        if j:fail("Desconecte o túnel para alterar os aplicativos.")
        if action in ("stop","remove","update","rollback","config","repair") and self.affecting_session(ids):
            if not plan.get("restore_session"):fail("A sessão de proxy mudou após a confirmação.")
            self.session_proxy.apply("proxy-local",plan["restore_session"])
            self.event("Preferências GNOME restauradas antes da parada.")

        if action=="install" and plan["mode"]=="quadlet" and not cap["quadlet"]:fail("Quadlet ficou indisponível.")
        if action in ("remove","clean"):
            if action=="clean" and (self.rt.exists("container",self.name(ids[0])) or os.path.lexists(self.unitpath(ids[0]))):fail("Recurso recriado.")
            if self.affecting_session(ids):fail("Restaure o proxy GNOME antes da remoção.")
            clean=plan["clean"]
            if clean and clean!=self.clean_plan(ids,clean["choices"]):fail("Os recursos mudaram. Abra a operação novamente.")
        done=[];details=[]
        try:
            if action=="install" and opts.get("expanded") and any(
                parse_instance(i)[1]=="blocky" and not (self.path(i)/"config.yml").exists() for i in ids):
                try:
                    opts["hosts_data"]=fetch_hagezi()
                    opts["hosts_mode"]="hagezi"
                    details.append("HaGeZi Pro + TIF Mini · "+str(opts["hosts_data"].count(b"\n"))+" domínios.")
                except (Problem,OSError):
                    try:
                        opts["hosts_data"]=fetch_hosts()
                        details.append("HaGeZi indisponível. Usando StevenBlack.")
                    except (Problem,OSError):
                        details.append("Listas externas indisponíveis. Lista básica local utilizada.")
            for iid in (list(reversed(ids)) if action in ("stop","remove","restart") else ids):
                if action=="install":
                    if parse_instance(iid)[0] not in TUN_STACKS:port_check(slots(*parse_instance(iid)))
                    self.add(iid,plan["images"][iid],opts,plan["mode"])
                elif action=="start":self.start(iid)
                elif action=="repair":details.append(iid+" · "+self.repair(iid))
                elif action in ("stop","restart"):self.stop(iid)
                elif action in ("enable","disable"):
                    self.quad_verify(iid);row=self.records[iid];before=row.copy();row["autostart"]=action=="enable"
                    try:
                        atomic(self.unitpath(iid),self.expected_quadlet(iid,row));self.rt.sc("daemon-reload");self.quad_verify(iid);self.save()
                    except Exception:
                        self.records[iid]=before;atomic(self.unitpath(iid),self.expected_quadlet(iid,before));self.rt.sc("daemon-reload",check=False);self.save();raise
                elif action=="remove":
                    self.dematerialize(iid)
                    if not self.records[iid].get("tunnel_only"):
                        members=self.db.setdefault("retained_networks",{}).setdefault(self.netname(*parse_instance(iid)),[])
                        if iid not in members:members.append(iid)

                    del self.records[iid];self.save()
                elif action=="backup":details.append(iid+" · "+self.backup(iid))
                elif action=="update":
                    details.append(iid+" · backup "+self.backup(iid))
                    key=self.records[iid]["key"];spec=plan["images"][iid]
                    with tempfile.TemporaryDirectory(prefix="build-",dir=self.root) as tmp:
                        image_id=self.fetch_tracked(iid,spec,key,opts,Path(tmp))
                    new={**self.records[iid],"image_id":image_id,"source":spec,"source_options":{k:opts[k] for k in ("commit","checksum") if key=="psiphon" and k in opts}}
                    if key=="arti":new.update(runtime_profile=ARTI_PROFILE,lyrebird=True)
                    self.regenerate(iid,new)
                elif action=="rollback":self.restore(iid,opts["backup"])
                elif action=="config":
                    details.append(iid+" · backup "+self.backup(iid));row=self.records[iid];key=row["key"]
                    p=self.path(iid)/CATALOG[key]["config"];old=regular(p,256000);new=validate_config(key,opts["config"])
                    # Atomic replacement needs a recreated manual container so
                    # bind mounts never retain an old inode.
                    self.dematerialize(iid)
                    def recreate():
                        self.materialize(iid,row)
                        if row["mode"]=="quadlet":self.rt.sc("daemon-reload");self.quad_verify(iid)
                    try:
                        atomic(p,new)
                        recreate()
                    except BaseException as exc:
                        try:
                            atomic(p,old)
                            if row["mode"]=="quadlet":
                                unit=self.unitpath(iid)
                                if unit.exists():
                                    if regular(unit).decode()!=self.expected_quadlet(iid,row):fail("Quadlet alterado externamente.")
                                    unit.unlink()
                                    self.rt.sc("daemon-reload")
                            obj=self.owned(iid)
                            if obj:self.rt.pm("rm",as_id(obj["Id"]))
                            recreate()
                        except Exception as recovery:
                            row["incomplete"]=True;self.save()
                            fail(f"Falha na configuração ({exc}). Recuperação pendente ({recovery}). Backup preservado.")
                        fail(f"Configuração anterior restaurada. {exc}")
                elif action=="test":
                    if iid in GUARD_RELAYS:
                        if len(ids)==1:fail("Teste a suíte completa pela entrada do Sing-box.")
                    else:details.append(iid+" · "+functional_test(self.records[iid]["ports"]))
                done.append(iid)
            if action=="install" and plan["mode"]=="quadlet":
                self.rt.sc("daemon-reload")
                for iid in done:self.quad_verify(iid)

            if action=="restart":
                for iid in ids:self.start(iid)

            if action in ("remove","clean"):self.finish_clean(ids,clean,details)
            self.event(action+" · "+", ".join(done))
            return dict(ok=True,message="Operação concluída.",details=details)
        except Exception as e:
            if action=="install":
                failures=[]
                # No containers were started by install. Clean up only records
                # created by this plan, leave configs/images for a safe retry.
                if plan["mode"]=="quadlet":self.rt.sc("daemon-reload",check=False)
                for iid in reversed(ids):
                    if iid not in self.records:continue
                    self.records[iid]["incomplete"]=True
                    self.save()
                    try:
                        self.dematerialize(iid);del self.records[iid];self.save()
                    except Exception as cleanup:failures.append(iid+": "+str(cleanup))
                details.append("Instalação interrompida. Dados, imagens e redes preservados.")
                if failures:details.extend(failures)
                done=[]
            self.event(action+" interrompida · "+", ".join(ids))
            return dict(ok=False,message=str(e),completed=done,details=details)
    def state(self,include_legacy=False):
        c=self.rt.capabilities();rows={};active_ids={}

        for iid,row in self.records.items():
            info={**row,"running":False,"status":"Indeterminado","backups":self.backups_for(iid)}
            if row.get("tunnel_only"):
                info.update(ports=[],status="Incompleto" if row.get("incomplete") else "Preparado",needs_repair=False)
                rows[iid]=info
                continue
            if row["scope"] in TUN_STACKS or retired(row["scope"],row["key"]):info["ports"]=[]
            if c["rootless"]:
                try:
                    p=self.owned(iid)
                    info["running"]=bool(p and (p.get("State") or {}).get("Running"))
                    if info["running"] and p:active_ids[as_id(p["Id"])]=iid
                    info["needs_repair"]=self.needs_repair(iid,p)
                    if row.get("incomplete"):info["status"]="Incompleto"
                    elif info["running"]:info["status"]="Em execução"
                    elif info["needs_repair"]:info["status"]="Reparação disponível"
                    elif row["mode"]=="quadlet":
                        self.quad_verify(iid);u=self.unit_info(iid)
                        info["unit_state"]=u.get("ActiveState")
                        if u.get("ActiveState")=="failed":info["status"]="Falhou"
                        elif u.get("ActiveState")=="activating" or u.get("SubState")=="auto-restart":info["status"]="Reiniciando"
                        else:info["status"]="Parado"
                    elif p:info["status"]=(p.get("State") or {}).get("Status","Parado")
                    else:info["status"]="Contêiner ausente"
                except (Problem,OSError,ValueError) as e:info["status"]=str(e)[:200]
            rows[iid]=info
        routing=self.routing_state(rows,c)
        t=routing["tunnel"]
        if t.get("managed") and t.get("scope") in TUN_STACKS:
            j=self.tunnel.load()
            if j and j["scope"]==t["scope"]:
                t["components"]={}
                for k in SCOPES[j["scope"]]:
                    iid=instance(j["scope"],k)
                    try:
                        container=self.tunnel.owned(j,k)
                        active=bool(container and container.get("State",{}).get("Running"))
                        status="Em execução" if active else "Parado"
                        if active and iid in rows:active_ids[as_id(container["Id"])]=iid
                    except (Problem,OSError,ValueError,KeyError):
                        active=False;status="Indeterminado"
                    t["components"][k]=status
                    if iid in rows and rows[iid].get("tunnel_only"):
                        rows[iid].update(running=active,status=status)
        if active_ids:
            try:
                raw=self.rt.pm("stats","--no-stream","--no-trunc","--format=json",*active_ids,timeout=5).stdout
                try:statrows=read_json(raw)
                except Problem:statrows=[read_json(line) for line in raw.splitlines() if line.strip()]
                if isinstance(statrows,dict):statrows=[statrows]
                if not isinstance(statrows,list):fail("Formato de estatísticas desconhecido.")
                for v in statrows:
                    cid=str(v.get("id","")).removeprefix("sha256:")
                    iid=active_ids.get(cid)
                    if iid:rows[iid]["stats"]={k:str(v.get(k,"—"))[:80] for k in ("cpu_percent","mem_usage","mem_percent","pids")}
            except (Problem,ValueError,TypeError,AttributeError):
                c["stats_error"]="Estatísticas do Podman indisponíveis."
        retained=[]
        for d in self.items.iterdir():
            if d.is_symlink() or not d.is_dir() or d.name in self.records:continue
            try:parse_instance(d.name);retained.append(d.name)
            except Problem:pass
        policies={}
        for scope in GUARD:
            try:policies[scope]=self.policy_state(scope)
            except Exception as e:policies[scope]={"error":str(e)}
        # Only expose retired names when an existing installation needs maintenance.
        leftovers=self.leftovers()
        inventory=[*rows.values(),*leftovers]
        catalog=visible_catalog()
        stacks=visible_stacks()
        for old in inventory:
            if old["key"]=="tor":catalog["tor"]=dict(name="Tor clássico",kind="Legado",config=None)

            if old["scope"] in RETIRED_SCOPES:stacks[old["scope"]]=STACKS[old["scope"]]
        return dict(version=VERSION,capabilities=c,catalog=catalog,policies=policies,leftovers=leftovers,retained=retained,stacks={k:dict(name=v[0],apps=v[1],detail=v[2],retired=k in RETIRED_SCOPES) for k,v in stacks.items()},
                    records=rows,routing=routing,events=self.events,host=HOST,legacy=self.legacy() if include_legacy else [],root=str(self.root))
    def legacy(self):
        self._legacy=legacy_inventory();return self._legacy
    def logs(self,iid):
        if iid not in self.records:fail("Instância não instalada.")
        self.rt.require();p=self.owned(iid)
        if p:
            r=self.rt.pm("logs","--tail","200",as_id(p["Id"]),timeout=15,check=False)
            if r.returncode==0 or self.records[iid]["mode"]!="quadlet":return (r.stdout+"\n"+r.stderr)[-40000:]
        if self.records[iid]["mode"]=="quadlet" and self.rt.journalctl:
            self.quad_verify(iid)
            return run([self.rt.journalctl,"--user","--no-pager","-n","200","-u",self.unit(iid)],10,False).stdout[-40000:]
        return "Sem registros disponíveis."
    def config(self,iid):
        if iid not in self.records:fail("Instância não instalada.")
        conf=CATALOG[self.records[iid]["key"]]["config"]
        if not conf:fail("Abra o painel da própria aplicação.")
        return regular(self.path(iid)/conf,256000).decode()
def dns_test(port,proto,timeout=5):
    rid=secrets.randbelow(65536)
    q=struct.pack("!HHHHHH",rid,0x0100,1,0,0,0)+b"\x07example\x03org\x00"+struct.pack("!HH",1,1)
    deadline=time.monotonic()+budget(timeout)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM if proto=="tcp" else socket.SOCK_DGRAM) as s:
        s.settimeout(budget(timeout));s.connect(("127.0.0.1",port))
        if proto=="tcp":
            s.sendall(struct.pack("!H",len(q))+q);n=struct.unpack("!H",dns_recv_n(s,2,deadline))[0];r=dns_recv_n(s,n,deadline)
        else:s.send(q);r=s.recv(65535)
        if len(r)<12:fail("Resposta DNS curta.")
        ident,flags,qd,an,_,_=struct.unpack("!HHHHHH",r[:12])
        if ident!=rid or not flags&0x8000 or flags&0xf or an==0:fail("DNS sem resposta positiva para example.org.")
def functional_test(ports):
    result=[]
    for p in ports:
        if p["label"]=="DNS":dns_test(p["host"],p["proto"]);result.append("DNS "+p["proto"].upper()+" OK")
        else:
            with socket.create_connection(("127.0.0.1",p["host"]),5):pass
            result.append(p["label"]+" TCP acessível")
    return "; ".join(result)


class NetworkRecovery:
    exclusive=Manager.exclusive
    def __init__(self,root,dns):
        safe_path(root)
        self.root=private_dir(root)
        self.mutex=threading.RLock()
        self.rt=Runtime()
        self.tunnel=TransparentTunnel(self)
        self.dns_guard=DNSGuard(self)
        self.owner=None
        path=self.dns_guard.path if dns else self.tunnel.path
        if path.exists() or path.is_symlink():
            record=read_json(regular(path,64000).decode())
            owner=record.get("owner") if isinstance(record,dict) else None
            if not isinstance(owner,str) or not re.fullmatch("[0-9a-f]{12}",owner):
                fail("Identificador da sessão inválido. Registro preservado.")
            self.owner=owner

def make_app(manager,origin,token,read_only=False):
    from fastapi import FastAPI,Request
    from fastapi.responses import JSONResponse,HTMLResponse,Response
    from starlette.concurrency import run_in_threadpool
    @contextlib.asynccontextmanager
    async def lifespan(app):
        stop=threading.Event()
        def collect():
            while not stop.is_set():
                for scope in monitored:
                    if stop.is_set():return
                    try:
                        collect_stats(scope,3600,background=True)
                    except (Problem,OSError,ValueError,TypeError,KeyError):continue
                stop.wait(20)
        worker=threading.Thread(target=collect,name="priv-manager-stats",daemon=True)
        worker.start()
        try:yield
        finally:
            stop.set()
            await run_in_threadpool(worker.join,5)
    app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None,lifespan=lifespan)
    app.state.job=None
    jobs_lock=threading.Lock()
    authority=urllib.parse.urlsplit(origin).netloc
    @app.middleware("http")
    async def guard(request:Request,call_next):
        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer"}
        if request.headers.get("host")!=authority or request.headers.get("origin") not in (None,origin):
            return JSONResponse({"message":"Origem inválida."},403,headers=headers)
        if request.url.path!="/":
            if not hmac.compare_digest(request.headers.get("authorization","").encode(),("Bearer "+token).encode()):
                return JSONResponse({"message":"Sessão inválida."},401,headers=headers)
            if request.method!="GET" and request.headers.get("origin")!=origin:
                return JSONResponse({"message":"Origem necessária."},403,headers=headers)
            if request.method not in ("GET","POST"):return Response(status_code=405,headers=headers)
            if request.method=="POST" and read_only:return JSONResponse({"message":"Sessão somente leitura."},403,headers=headers)
            if request.method=="POST":
                try:n=int(request.headers.get("content-length","0"))
                except ValueError:n=-1
                limit=4_500_000 if request.url.path=="/api/fx/import" else 350000
                if n<=0 or n>limit:return JSONResponse({"message":"Tamanho de solicitação inválido."},413,headers=headers)
        r=await call_next(request)
        for k,v in headers.items():r.headers[k]=v
        return r
    @app.exception_handler(Problem)
    async def problem(_request,ex):return JSONResponse({"message":str(ex)},409)
    @app.get("/")
    def index():
        nonce=secrets.token_urlsafe(20)
        return HTMLResponse(HTML.replace("{{NONCE}}",nonce),headers={"Content-Security-Policy":f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"})
    @app.get("/api/health")
    def health():
        # Authenticated by the same middleware; no inventory/network probing.
        return {"ok":True,"app":"priv-manager","version":VERSION,
                "pid":os.getpid(),"read_only":read_only}
    def idle():
        with jobs_lock:
            if app.state.job and app.state.job["state"]=="running":fail("Operação em andamento. Aguarde a conclusão.")
    @app.get("/api/state")
    def state():
        idle()
        with manager.mutex:return {**manager.state(),"online_country":ONLINE_COUNTRY,"read_only":read_only,
                                  "script":shlex.quote(Path(__file__).name),
                                  "packaged":packaged(),"recovery_command":shlex.quote(sys.executable) if packaged() else "python3 "+shlex.quote(Path(__file__).name)}
    from collections import deque
    history={}
    missed={}
    monitored=tuple(k for k,v in SCOPES.items() if "blocky" in v)
    @app.get("/api/stats/{scope}")
    def stats(scope:str,period:int=3600):
        if scope not in monitored or period not in (3600,86400,604800):fail("Seleção inválida.")
        return collect_stats(scope,period)

    def collect_stats(scope,period,background=False):
        idle()
        if not manager.mutex.acquire(blocking=not background):return {}
        try:
            j=manager.tunnel.load()
            q=history.setdefault(scope,deque(maxlen=40322))
            started=stamp=time.monotonic()
            def stale(reason):
                result=dns_history(q,stamp,None,None,period,append=False)
                return dict(result,reason=reason,mode="Histórico",age=int(stamp-q[-1][0]) if q else None)
            if j and j["scope"]!=scope:return stale("Outro perfil está conectado. Atualize o painel.")
            try:
                source_info,reason=blocky_source(manager,scope,j)
                if not source_info:return {} if not j and not q else stale(reason)
                port,mode,source=source_info
                if q and q[-1][2]==source and stamp-q[-1][0]<10:
                    return dict(dns_history(q,stamp,q[-1][1],source,period,append=False),mode=mode,misses=missed.get(scope))
            except (OSError,ValueError,OverflowError,IndexError,KeyError,TypeError,Problem):
                return stale("Não foi possível identificar a instância do Blocky.")
        finally:manager.mutex.release()
        # A slow HTTP server must not block operations on the inventory.
        try:
            raw=read_metrics(port)
            counters=dns_sample(raw)
            values=re.findall(rb"(?m)^blocky_cache_(?:misses_total|miss_count)(?:\{[^}]*\})?[ \t]+([0-9.eE+-]+)",raw)
            misses=sum(int(float(x)) for x in values) if values else None
        except (OSError,ValueError,OverflowError,IndexError,KeyError,TypeError,Problem):
            counters=None
        with manager.mutex:
            stamp=time.monotonic()
            try:current,_=blocky_source(manager,scope,manager.tunnel.load())
            except (OSError,ValueError,KeyError,TypeError,Problem):current=None
            if current!=source_info:return stale("A sessão mudou durante a coleta.")
            if counters is None:return stale("Métricas indisponíveis. Confira o Prometheus do Blocky.")
            if q and q[-1][2]==source and q[-1][0]>started:
                counters=q[-1][1]
            else:missed[scope]=misses
            return dict(dns_history(q,stamp,counters,source,period),mode=mode,misses=missed.get(scope))
    @app.get("/api/legacy")
    def legacy():
        idle();return manager.legacy()
    @app.get("/api/config/{iid}")
    def config(iid:str):
        idle()
        with manager.mutex:return {"text":manager.config(iid)}
    @app.get("/api/logs/{iid}")
    def logs(iid:str):
        idle()
        with manager.mutex:return {"text":manager.logs(iid)}
    @app.post("/api/plan")
    async def plan(request:Request):
        idle()
        try:b=await request.json()
        except ValueError:fail("JSON inválido.")
        def prepare():
            return manager.prepare_web(b)
        return await run_in_threadpool(prepare)
    @app.post("/api/apply")
    async def apply(request:Request):
        try:b=await request.json()
        except ValueError:fail("JSON inválido.")
        ticket=b.get("ticket") if isinstance(b,dict) else None
        if not isinstance(ticket,str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}",ticket):fail("Plano inválido.")
        with jobs_lock:
            if app.state.job and app.state.job["state"]=="running":fail("Operação em andamento.")
            app.state.job=dict(id=secrets.token_hex(8),state="running",message="Operação em andamento. Aguarde.",started=time.time())
            job=app.state.job
        def task():
            try:
                with manager.exclusive():result=manager.execute(ticket)
            except Exception as e:result=dict(ok=False,message=str(e))
            with jobs_lock:job.update(state="finished",result=result)
        threading.Thread(target=task,name="priv-manager-operation",daemon=False).start()
        return dict(id=job["id"])
    @app.get("/api/job")
    def job():
        with jobs_lock:return app.state.job or {"state":"idle"}
    # Firefox VPN account/backup management: the core is started on demand by
    # panel/import/export and stopped automatically when the tunnel starts.
    @app.post("/api/fx/stop")
    def fx_stop():
        idle()
        with manager.exclusive():return dict(ok=True,message=manager.tunnel.fx_account_stop())
    @app.post("/api/fx/panel")
    def fx_panel():
        idle()
        with manager.exclusive():return manager.tunnel.fx_account_panel()
    @app.post("/api/fx/export")
    def fx_export():
        idle()
        with manager.exclusive():return manager.tunnel.fx_account_export()
    @app.post("/api/fx/import")
    async def fx_import(request:Request):
        idle()
        try:b=await request.json()
        except ValueError:fail("JSON inválido.")
        data=b.get("data") if isinstance(b,dict) else None
        def run():
            with manager.exclusive():return manager.tunnel.fx_account_import(data)
        return await run_in_threadpool(run)
    return app

HTML=r"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Priv Manager · GuardVPN</title>
<style>
*{box-sizing:border-box}html{color-scheme:dark}body{--bg:#0c1016;--side:#10151d;--card:#151c26;--line:#283442;--ink:#edf3fa;--dim:#9cabbc;--green:#56dfb6;--soft:#18342f;--blue:#79afff;--warn:#f3ba76;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,-apple-system,sans-serif;margin:0}body.light{color-scheme:light;--bg:#f2f5f9;--side:#fff;--card:#fff;--line:#d8e0e9;--ink:#182332;--dim:#536277;--green:#00775b;--soft:#dbf3e9;--blue:#235ab1;--warn:#985b12}button,input,select,textarea{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:9px 12px}button,select{cursor:pointer} .gv .picker .profiles{margin-bottom:0} .gv .picker{padding:18px 22px}button:hover{border-color:var(--blue)}button:disabled{opacity:.45;cursor:not-allowed}button.primary{background:var(--green);color:var(--bg);border-color:var(--green);font-weight:650}button.danger{color:#f19797}body.light button.danger{color:#ae293a}a{color:var(--blue);text-decoration:none}a:hover{text-decoration:underline}button:focus-visible,input:focus-visible,a:focus-visible,textarea:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
.brand{display:flex;gap:10px;align-items:center;margin:0 8px 24px}.logo{display:grid;place-content:center;width:42px;height:42px;border-radius:12px;background:linear-gradient(135deg,var(--soft),var(--card));color:var(--green);font-weight:800;font-size:19px;border:1px solid var(--line);overflow:hidden}.logo svg{width:26px;height:26px}.brand strong{font-size:17px;display:block;letter-spacing:-.3px}.brand small{font-size:11px}small,.muted{color:var(--dim)}nav{display:flex;flex-direction:column;gap:4px}nav button{text-align:left;border:0;background:none;padding:10px 12px;width:100%;display:flex;gap:10px;align-items:center}nav button[aria-current=page]{background:var(--soft);color:var(--green);font-weight:650}nav svg{width:18px;height:18px;flex-shrink:0}nav .group{font-size:11px;color:var(--dim);letter-spacing:.05em;text-transform:uppercase;padding:12px 12px 3px}.sidefoot{margin-top:auto;padding:18px 10px 0;color:var(--dim);font-size:12px}
main{margin:0}header{min-height:65px;padding:12px 26px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:12px;background:var(--side);position:sticky;top:0;z-index:2}.headerleft{min-width:0;display:flex;align-items:center;gap:10px}.sys{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.pill{display:inline-flex;align-items:center;gap:5px;padding:4px 9px;background:var(--soft);color:var(--green);border:1px solid var(--line);border-radius:20px;font-size:12px;white-space:nowrap}.pill.warn{background:var(--side);color:var(--warn)}.dot{width:7px;height:7px;border-radius:50%;background:currentColor;display:inline-block}.actions{display:flex;align-items:center;gap:7px;flex-wrap:wrap}#view{max-width:1500px;margin:0 auto;padding:28px}.heading{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;margin-bottom:22px}h1{font-size:26px;margin:0 0 4px;letter-spacing:-.7px}h2{font-size:16px;margin:0 0 12px}h3{font-size:15px;margin:0 0 6px}p{margin:5px 0 12px}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}.grid.two{grid-template-columns:repeat(2,minmax(0,1fr))}.grid.four{grid-template-columns:repeat(4,minmax(0,1fr))}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:17px;min-width:0;display:flex;flex-direction:column;gap:12px}.card .actions{margin-top:auto}.cardtop{display:flex;justify-content:space-between;gap:8px;align-items:flex-start}.appicon{height:36px;width:36px;display:grid;place-content:center;border-radius:10px;background:var(--soft);color:var(--green);font-weight:700}.metric{font-size:29px;font-weight:700;line-height:1.15}.caption{overflow-wrap:anywhere;font-size:12px;color:var(--dim)}.section{margin:24px 0 12px;font-size:15px;font-weight:650}.notice{padding:13px 15px;background:var(--card);border:1px solid var(--line);border-left:3px solid var(--green);border-radius:8px;margin:12px 0}.notice.warn{border-left-color:var(--warn)}.list{border:1px solid var(--line);border-radius:12px;overflow:hidden;background:var(--card)}.row{padding:13px 15px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:12px}.row:last-child{border-bottom:0}.row>div{min-width:0;overflow-wrap:anywhere}.row .actions{justify-content:flex-end}.path{font-family:ui-monospace,monospace;font-size:12px;overflow-wrap:anywhere}.ports{display:flex;flex-wrap:wrap;gap:5px}.ports span,.chip{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:3px 7px;font-size:12px}.stackflow{display:flex;align-items:center;gap:7px;flex-wrap:wrap}.split{display:grid;grid-template-columns:minmax(0,1fr) minmax(260px,.6fr);gap:15px}dialog{border:1px solid var(--line);background:var(--side);color:var(--ink);border-radius:14px;padding:22px;width:min(720px,calc(100% - 30px));max-height:85vh;overflow:auto;box-shadow:0 16px 80px #0008}dialog::backdrop{background:#0009}dialog header{position:static;padding:0 0 12px;background:none;margin:0 0 12px}dialog footer{display:flex;justify-content:flex-end;gap:8px;margin-top:15px}textarea{width:100%;min-height:220px;font:13px/1.5 ui-monospace,monospace;resize:vertical;tab-size:2}label{display:block;font-size:13px;color:var(--dim);margin:10px 0 5px}input.full,select.full{width:100%}pre{white-space:pre-wrap;word-break:break-word;font:12px/1.5 ui-monospace,monospace;background:var(--bg);border-radius:8px;padding:12px;max-height:48vh;overflow:auto}.progress{height:4px;background:var(--line);border-radius:8px;overflow:hidden}.progress span{display:block;height:100%;width:35%;background:var(--green);animation:move 1.5s linear infinite}@keyframes move{from{transform:translateX(-110%)}to{transform:translateX(410%)}}#toast{position:fixed;bottom:18px;right:18px;z-index:9;background:var(--side);border:1px solid var(--line);box-shadow:0 8px 26px #0005;padding:12px 17px;border-radius:8px;max-width:440px}#veil{display:none}.scroll{overflow:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:11px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--dim);font-weight:550}td{overflow-wrap:anywhere}td .actions{min-width:190px}#banner{margin-bottom:14px}
@media(max-width:1100px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.grid.four{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:800px){body.menu #veil{display:block;position:fixed;inset:0;background:#0008;z-index:4}main{margin-left:0}header{padding:10px 16px}#view{padding:20px 16px}.sys{max-width:44vw}.split{grid-template-columns:1fr}}
@media(max-width:540px){.grid,.grid.two{grid-template-columns:1fr}.heading{flex-wrap:wrap}.row{align-items:flex-start;flex-direction:column}.row .actions{justify-content:flex-start}.card{padding:14px}h1{font-size:23px}.hide-mobile{display:none}}
body{font-size:15px;--mint:var(--green);--mut:var(--dim);--gold:var(--warn)}
body:not(.light){--bg:#0b1016;--card:#131c26;--side:#10171f;--green:#64e4bd;--dim:#a4b4c5}
main{margin:0}#view{display:block;max-width:1096px;width:92%;padding:0;margin:32px auto 56px}
#bar{position:relative;padding:18px max(4%,calc(50% - 548px));flex-wrap:wrap;gap:10px}
.brand{margin:0}.brand strong{font-size:18px}.logo{width:40px;height:40px}
#nav{display:flex;flex-flow:row wrap;gap:4px}#nav button{width:auto;color:var(--dim);font-size:15px;justify-content:center;border:1px solid transparent;border-radius:10px}
#nav button[aria-current=page]{color:var(--green);background:var(--soft)}
#nav button:hover,.profile:hover{border-color:var(--green)}
#tools{position:relative}#tools summary{cursor:pointer;list-style:none;padding:9px;color:var(--dim)}
#tools[open] summary,#tools.active summary{color:var(--green)}
#extras{position:absolute;right:0;top:46px;z-index:8;padding:9px;width:min(270px,90vw);border:1px solid var(--line);border-radius:14px;background:var(--card);box-shadow:0 14px 40px #0005;max-height:68vh;overflow:auto}
#extras button{display:block;width:100%;text-align:left;background:transparent;border-color:transparent}
#extras button:hover,#extras button[aria-current=page]{background:var(--soft);color:var(--green)}
#foot,.spread,.item{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
#foot{max-width:1096px;width:92%;margin:20px auto;border-top:1px solid var(--line);padding:18px 0;color:var(--dim);font-size:13px}
h1{font-size:32px;letter-spacing:-1px}.gv h2{font-size:19px;margin:0}.gv p{color:var(--dim);margin:4px 0;line-height:1.55}.gv section{padding:24px;background:var(--card);border:1px solid var(--line);border-radius:18px;margin:18px 0}
.gv .hero{display:grid;grid-template-columns:1.15fr 1fr;padding:0;overflow:hidden}.left,.right{padding:28px;min-width:0}.left{background:radial-gradient(ellipse at top left,#6586a332,transparent 85%);display:flex;flex-direction:column;align-items:flex-start}.right{border-left:1px solid var(--line)}
.title{font-size:clamp(24px,3vw,33px);font-weight:680;letter-spacing:-.8px;line-height:1.25;margin:16px 0 10px}
.gv .left .actions{margin-top:auto;padding-top:24px}.gv button{padding:10px 15px;font-weight:550;border-radius:10px}
.gv .link{color:var(--green);border:0;background:none;padding:6px 0}.item{padding:14px 0;border-bottom:1px solid var(--line)}.item:last-child{border:0;padding-bottom:0}.profiles{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:16px 0}
.gv .profile{text-align:left;background:var(--side);padding:18px;display:grid;gap:8px;border-radius:14px;color:var(--ink);white-space:normal}.profile strong{font-size:20px}.profile small{font-weight:400;font-size:14px}.gv .chosen{border-color:var(--green);background:var(--soft)}.ring{height:16px;width:16px;border:1px solid #748798;border-radius:50%}.chosen .ring{border:4px solid var(--green)}.chosen small:last-child{color:var(--green)}
.gv .pill,.neutral{font-size:13px;padding:5px 12px}.neutral{border-radius:24px;background:var(--side);color:var(--dim)}.gv .card{border-radius:15px;padding:21px}.gv select{max-width:100%}.gv details{margin-top:15px}.gv summary{cursor:pointer;color:var(--green)}.gv .grid{margin-top:16px}.gv .item>div{min-width:0;overflow-wrap:anywhere}
@media(max-width:1010px){#nav{order:3;width:100%;display:grid;grid-template-columns:repeat(4,1fr)}#nav button{width:100%}}
@media(max-width:760px){#view{margin-top:18px}.gv .hero,.profiles,.gv .grid.two{grid-template-columns:1fr}.right{border:0;border-top:1px solid var(--line)}.gv section,.left,.right{padding:17px}#bar{padding:14px 4%}#nav{grid-template-columns:repeat(2,1fr)}#nav button{font-size:14px;padding:9px 4px}.gv .profile{gap:4px;padding:14px}.title{font-size:26px}.brand strong{font-size:15px}.logo{height:32px;width:32px}#bar .actions{gap:3px}#bar .actions button{padding:8px}#tools summary{padding:6px}}
 .gv .profiles.modes{grid-template-columns:repeat(2,minmax(0,1fr));margin-bottom:0}
.gv .modes .profile strong{font-size:16px}.gv .modes .profile{padding:14px 18px}.gv .profile:disabled.chosen{opacity:1}.gv .profile:disabled{cursor:default}
.gv .item code{user-select:all;overflow-wrap:anywhere;color:var(--green)}.gv .item small{display:block}
@media(max-width:650px){.gv .profiles.modes{grid-template-columns:1fr}.gv .picker .profile{padding:12px}.gv .profiles{gap:8px}}
.policy{margin:22px 0 0;padding:0;border:0;min-width:0}.policy legend,.policy h3{font-size:17px;font-weight:650;padding:0}.policy h3{margin-top:20px}.policy textarea{min-height:105px;display:block;margin-top:6px}.policy select{margin-top:5px;color:var(--ink)}.policy .grid{margin-top:5px}.policy .actions{margin-top:15px}.policy label{font-size:14px}.policy .caption{overflow-wrap:anywhere;font-size:13px}
#banner{max-width:1450px;margin:16px auto;white-space:pre-wrap;overflow-wrap:anywhere}
#working:not([hidden]){position:fixed;z-index:50;bottom:1.5rem;left:50%;transform:translateX(-50%);background:var(--side);color:inherit;border:1px solid var(--line);border-radius:14px;padding:14px 24px;box-shadow:0 8px 32px #0004;max-width:90vw;width:max-content}
#working::before{content:"";display:inline-block;vertical-align:middle;margin-right:12px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;width:13px;height:13px;animation:pending 1s linear infinite}
@keyframes pending{to{transform:rotate(360deg)}}
@media(prefers-reduced-motion:reduce){#working::before{animation:none}}
#modal .danger{font-weight:600}#modal button:disabled{opacity:.5;cursor:default}
[hidden]{display:none!important}.pool{display:grid;grid-template-columns:repeat(auto-fit,minmax(212px,1fr));gap:10px;margin:14px 0}.policy .pool label{display:flex;align-items:center;gap:9px;background:var(--soft);border:1px solid var(--line);padding:12px;border-radius:12px;font-size:14px}.pool input[type=checkbox]{width:18px;height:18px;accent-color:var(--green);margin:0}.pool label:has(:checked){border-color:var(--green)}
.gmap{--dots:var(--green);display:grid;align-content:center;padding:18px;background:radial-gradient(ellipse,#36d4ae12,transparent 75%)}.gmap svg{width:100%;opacity:.5}.strip{grid-column:1/-1;display:grid;grid-template-columns:repeat(4,1fr);padding:18px 24px;border-top:1px solid var(--line);gap:14px}.strip b,.nums b{display:block;margin-top:6px}.nums{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:16px}.nums b{font-size:clamp(18px,2vw,26px)}.gv .dash{display:grid;grid-template-columns:1.5fr 1fr;gap:18px;margin:18px 0}.gv .dash section{margin:0;min-width:0}.graph{display:block;width:100%;height:110px;margin-top:20px}.gv details.switcher{margin:18px 0}.switcher summary{color:var(--green);cursor:pointer}.gv .hero .left{justify-content:center}.gv .hero .title{font-size:clamp(26px,3vw,38px)}@media(max-width:800px){.gv .dash,.gv .hero{grid-template-columns:1fr}.strip{grid-template-columns:1fr 1fr}.gmap{display:none}.nums small{font-size:12px}}
.flag{font-family:"Noto Color Emoji","Apple Color Emoji","Twemoji Mozilla","Segoe UI Emoji",sans-serif;font-weight:400;font-style:normal}
.dns-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:16px 0}.dns-metrics>div{border:1px solid var(--line);border-radius:12px;background:var(--side);padding:13px;min-width:0}.dns-metrics b{display:block;font-size:clamp(20px,2vw,28px);margin:5px 0}.dns-metrics small{color:var(--dim)}.dns-meter{height:9px;background:var(--side);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:13px 0 6px}.dns-meter span{display:block;height:100%;background:var(--warn)}.dns-legend{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0 4px;color:var(--dim);font-size:12px}.dns-legend i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:5px}.dns-graph{display:block;width:100%;height:156px;margin:10px 0 0;background:var(--side);border-radius:12px}.dns-graph rect{transition:height .35s,y .35s}@media(max-width:650px){.dns-metrics{grid-template-columns:1fr 1fr}}
</style></head><body>
<header id="bar"><div class="brand"><div class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="M12 2.5 20 5.5v6.2c0 4.9-3.4 8.6-8 9.8-4.6-1.2-8-4.9-8-9.8V5.5Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><circle cx="12" cy="10" r="2.1" stroke="currentColor" stroke-width="1.7"/><path d="M10.9 12h2.2l.7 4.5h-3.6Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg></div><div><strong>Priv Manager</strong><small id="appVersion"></small></div></div>
<nav id="nav" aria-label="Principal"></nav>
<div class="actions"><button id="refresh" title="Atualizar inventário" aria-label="Atualizar inventário">↻</button><button id="theme" title="Alternar tema" aria-label="Alternar tema claro/escuro" aria-pressed="false">◐</button><details id="tools"><summary>Mais ▾</summary><div id="extras"></div></details></div></header>
<main><div id="banner" class="notice warn" role="alert" hidden></div><div id="view" aria-live="polite"><div class="notice">Conectando ao painel local…</div></div><div id="foot"><span id="system"></span><span id="runtime"></span></div></main>
<div id="working" role="status" aria-live="polite" hidden></div><dialog id="modal"></dialog><div id="toast" hidden role="status"></div>
<script nonce="{{NONCE}}">
const $=id=>document.getElementById(id);
const esc=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const btn=(label,action,scope="",key="",extra="",cl="")=>'<button class="'+cl+'" data-action="'+esc(action)+'" data-scope="'+esc(scope)+'" data-key="'+esc(key)+'" data-extra="'+esc(extra)+'">'+esc(label)+'</button>';
const pill=(v,good=true)=>'<span class="pill '+(good?'':'warn')+'"><i class="dot"></i>'+esc(v)+'</span>';
const heading=(h,sub,action="")=>'<div class="heading"><div><h1>'+esc(h)+'</h1><div class="muted">'+esc(sub)+'</div></div><div class="actions">'+action+'</div></div>';
const row=(a,b)=>'<div class="row"><div>'+a+'</div><div class="actions">'+b+'</div></div>';
const list=x=>'<div class="list">'+x+'</div>';
const catalogPages=[['diagnosis','Diagnóstico'],['overview','Visão geral','M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z'],['dnsapps','Aplicativos DNS','M3 4h18v6H3z M3 14h18v6H3z M6 7h2 M6 17h2'],['apps','Todos os aplicativos','M4 6l8-4 8 4v12l-8 4-8-4z M4 6l8 4 8-4 M12 10v12'],['stacks','Stacks e suítes','M3 7l9-5 9 5-9 5z M3 12l9 5 9-5 M3 17l9 5 9-5'],['services','Serviços','M4 6h16 M4 12h16 M4 18h16 M7 4v4 M15 10v4 M9 16v4'],['routing','Roteamento','M4 6h16 M16 2l4 4-4 4 M20 18H4 M8 14l-4 4 4 4'],['maintenance','Manutenção','M4 6h16 M9 6V3h6v3 M6 6l1 15h10l1-15 M10 10v7 M14 10v7'],['legacy','Inventário nativo','M4 4h16v16H4z M8 9h8 M8 14h8'],['host','Integração com o sistema','M12 2l8 4v6c0 5-8 10-8 10S4 17 4 12V6z M8 12l3 3 5-6'],['environment','Compatibilidade','M3 5h18v14H3z M7 9l3 3-3 3 M13 15h4'],['history','Histórico','M12 7v6l4 2 M3 12a9 9 0 1 0 3-7 M3 3v6h6']];
let data=null,view='connection',filter='all',query='',legacy=null,token='',busy=false,toastTimer,jobTimer;
const labels={policy:'filtro e servidores DNS',clean:'Limpar resíduos','dns-use':'Ativar DNS protegido','dns-stop':'Desativar DNS Guard','dns-test':'Testar DNS do sistema',install:'Instalar',repair:'Reparar',start:'Iniciar',stop:'Parar',restart:'Reiniciar',enable:'Ativar no login',disable:'Desativar no login',remove:'Desinstalar',update:'Atualizar',backup:'Backup',rollback:'Restaurar',config:'Salvar configuração',test:'Testar',purge:'Apagar dados','tun-start':'Ativar túnel transparente','tun-stop':'Desconectar','tun-test':'Testar roteamento transparente'};
const ids=(s,k)=>s==='individual'?k:s+'--'+k;
function notify(s){$('toast').textContent=s;$('toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').hidden=true,5000)}
function operationError(s){const banner=$('banner');banner.textContent=s;banner.hidden=false;if($('modal').open)$('modal').close()}
function clearOperationError(){$('banner').hidden=true;$('banner').textContent=''}
async function request(path,body){
 let r=await fetch(path,{method:body===undefined?'GET':'POST',headers:{Authorization:'Bearer '+token,...(body===undefined?{}:{'Content-Type':'application/json'})},body:body===undefined?undefined:JSON.stringify(body),cache:'no-store'});
 let d=await r.json();if(!r.ok)throw Error(d.message||'Solicitação recusada');return d;
}
const topPages=[['connection','Conexão'],['diagnosis','Diagnóstico'],['filterdns','Blocky'],['overview','Visão geral']];
const profiles={'proxy-arti':['Arti','Lyrebird opcional'],guardvpn:['Psiphon','Blocky integrado'],'guardvpn-fx':['Firefox VPN','Blocky integrado']};
let selectedProfile='',systemDNS='';
const link=(text,id)=>btn(text,'nav',id,'','','link');
const item=(a,b)=>'<div class="item"><div>'+a+'</div>'+b+'</div>';
const neutral=x=>'<span class="neutral">'+esc(x)+'</span>';
function nav(){
 const button=([id,name])=>'<button data-nav="'+id+'" aria-current="'+(view===id?'page':'false')+'">'+esc(name)+'</button>';
 $('nav').innerHTML=topPages.map(button).join('');
 $('extras').innerHTML=catalogPages.filter(([id])=>!topPages.some(([k])=>id===k)).map(button).join('');
 $('tools').classList.toggle('active',!topPages.some(([k])=>k===view));
}
const filterProfiles=profiles;
function profileMenu(){
 return '<select id="profileMenu" aria-label="Perfil do Blocky">'+Object.entries(filterProfiles).map(([s,[n]])=>'<option value="'+s+'" '+(s===selectedProfile?'selected':'')+'>'+n+'</option>').join('')+'</select>';
}
function pickedDNS(){
 const d=data.routing.dns;
 return d.candidates.find(x=>x.iid===(systemDNS||d.iid));
}
function dnsChooser(){
 const d=data.routing.dns,t=data.routing.tunnel,sel=pickedDNS(),ok=available()&&!data.routing.session.managed;
 const title=sel?routeName(sel):'Escolha um resolvedor';
 let buttons='';
 if(d.managed&&!data.read_only)buttons=(d.active?btn('Testar DNS','dns-test'):'')+btn('Desativar DNS Guard','dns-stop','','','','danger');
 else if(sel&&ok)buttons=sel.ready&&d.ready?btn('Usar como DNS do sistema','dns-use',sel.scope,sel.key,'','primary'):!sel.ready?btn('Iniciar','start',sel.scope,sel.scope==='individual'?sel.key:'','','primary'):link('Ver requisitos','routing');
 if(!d.candidates.length)buttons+=view==='dnsapps'?'<p>Instale um aplicativo abaixo para selecioná-lo.</p>':link('Ver aplicativos DNS','dnsapps');
 return '<section><div class="spread"><h2>'+esc(title)+'</h2>'+(d.active?pill('DNS ativo · '+d.iid):neutral(t.managed?'DNS virtual do túnel':'DNS Guard inativo'))+'</div>'+
 '<p>Opcional para uso fora do túnel. O GuardVPN já inclui seu próprio Blocky. Ativar o DNS Guard altera a resolução do sistema até a restauração.</p>'+
 (d.candidates.length?'<div class="item"><select id="resolver" aria-label="Resolvedor local"><option value="">Selecionar aplicativo</option>'+d.candidates.map(c=>'<option value="'+esc(c.iid)+'" '+(sel?.iid===c.iid?'selected':'')+'>'+esc(routeName(c))+' · '+(c.ready?'em execução':'parado')+'</option>').join('')+'</select><div class="actions">'+buttons+'</div></div>':'<div class="actions">'+buttons+'</div>')+
 (sel&&sel.iid!==d.iid&&d.managed?'<p>Restaure o DNS antes de trocar de aplicativo.</p>':'')+'</section>';
}
const dnsCatalog=[['cloudflare','Cloudflare · 1.1.1.1'],['quad9','Quad9 · 9.9.9.9'],['adguard','AdGuard · 94.140.14.140'],['controld','Control D · 76.76.2.0'],['google','Google · 8.8.8.8']];
let period=3600,seq=0;
function activity(){return '<section><div class="spread"><h2>Atividade DNS · Blocky</h2><select id="windowDNS" aria-label="Período">'+[[3600,'1 hora'],[86400,'24 horas'],[604800,'7 dias']].map(([v,l])=>'<option value="'+v+'" '+(period===v?'selected':'')+'>'+l+'</option>').join('')+'</select></div><div id="numbers">Consultando Blocky…</div></section>'}
function dnsChart(series,fmt){
 const names=['Consultas','Bloqueadas','Cache'],colors=['var(--green)','var(--warn)','var(--blue)'];
 const peak=Math.max(1,...series.flat().filter(Number.isFinite)),bars=[];
 for(let i=0;i<24;i++){
  for(let k=0;k<3;k++){
   const value=series[k]?.[i];if(!Number.isFinite(value))continue;
   const height=value?Math.max(2,130*value/peak):1;
   bars.push('<rect x="'+(i*20+3+k*5)+'" y="'+(140-height)+'" width="4" height="'+height+'" rx="1" fill="'+colors[k]+'"><title>'+names[k]+' · intervalo '+(i+1)+' · '+fmt(value)+'</title></rect>');
  }
 }
 return '<div class="dns-legend">'+names.map((name,i)=>'<span><i style="background:'+colors[i]+'"></i>'+name+'</span>').join('')+'</div>'+
 '<svg class="dns-graph" viewBox="0 0 480 150" preserveAspectRatio="none" role="img" aria-label="Consultas, bloqueios e acertos no cache em 24 intervalos; barras agrupadas">'+
 '<path d="M0 140H480" stroke="var(--line)"/>'+bars.join('')+'</svg>'+
 '<div class="spread"><small>−'+({3600:'1 h',86400:'24 h',604800:'7 dias'})[period]+'</small><small>Agora</small></div>';
}
async function sampleDNS(){
 const target=$('numbers'),id=++seq,routing=data?.routing;
 const local=Object.entries(data?.records||{}).filter(([i,x])=>x.key==='blocky'&&x.running&&!x.tunnel_only);
 const current=local.find(([i])=>i===routing?.dns?.iid)||local.find(([,x])=>x.scope===selectedProfile)||(local.length===1?local[0]:null);
 const s=view==='filterdns'?selectedProfile:(routing?.tunnel?.managed?routing.tunnel.scope:(current?current[1].scope:selectedProfile));
 if(!target||!data||busy||!['filterdns','connection','overview'].includes(view))return;
 try{
 const r=await request('/api/stats/'+s+'?period='+period);
 if(id!==seq||target!==$('numbers'))return;
 const reason=r.reason?'<p>'+esc(r.reason)+'</p>':'';
 if(!r.current&&!r.totals){target.innerHTML=reason||'<p>Sem amostras. O Blocky coleta métricas enquanto o perfil está conectado; o histórico desta sessão não persiste após fechar o painel.</p>';return}
 const fmt=x=>x==null?'—':Number(x).toLocaleString('pt-BR');
 const counts=r.totals||r.current;
 const rate=counts?.[0]>0?Math.max(0,Math.min(100,100*(counts[1]||0)/counts[0])):null;
 const hitRate=counts?.[0]>0&&counts[2]!=null?Math.max(0,Math.min(100,100*counts[2]/counts[0])):null;
 const cards=counts?'<div class="dns-metrics">'+['Consultas','Bloqueadas','Acertos no cache'].map((l,i)=>'<div><small>'+l+'</small><b>'+fmt(counts[i])+'</b><small>'+(i===1&&rate!=null?rate.toFixed(1)+'% das consultas':i===2&&hitRate!=null?hitRate.toFixed(1)+'% das consultas':r.totals?'no período observado':'desde o início do Blocky')+'</small></div>').join('')+'</div>':'';
 const meter=rate==null?'':'<div class="dns-meter" role="meter" aria-label="Consultas bloqueadas" aria-valuemin="0" aria-valuemax="100" aria-valuenow="'+rate.toFixed(1)+'"><span style="width:'+rate.toFixed(1)+'%"></span></div><small>'+rate.toFixed(1)+'% bloqueadas no '+(r.totals?'período observado':'acumulado atual')+'</small>';
 const heading='<p><b>'+esc(profiles[s]?.[0]||data.stacks[s]?.name||'Blocky individual')+'</b> · '+esc(r.mode||'Blocky')+(r.age!=null?' · última amostra há '+fmt(r.age)+' s':'')+'</p>';
 const details=r.current&&r.totals?'<small>Acumulado desde o início do Blocky: '+fmt(r.current[0])+' consultas · '+fmt(r.current[1])+' bloqueadas · '+fmt(r.current[2])+' acertos no cache.</small>':'';
 target.innerHTML=reason+heading+cards+meter+
 (r.totals?dnsChart(r.series||[r.bins,[],[]],fmt):'<p>Aguardando a segunda amostra para traçar o gráfico.</p>')+
 details+(r.misses!=null?'<small>Falhas no cache (acumulado): '+fmt(r.misses)+'. Consultas sem bloqueio são encaminhadas aos provedores DoH configurados.</small>':'')+
 '<small>'+(data.demo?'Dados simulados':'Amostras em memória a cada 20 s; lacunas e reinícios não são contados como tráfego. Nenhum domínio é armazenado.')+'</small>'
 }catch(e){if(id===seq)target.textContent='Métricas indisponíveis.'}
}
function region(code){
 if(typeof code!=='string'||!/^[A-Z]{2}$/.test(code)||['XX','ZZ'].includes(code))return '';
 const flag=String.fromCodePoint(...Array.from(code,c=>127397+c.charCodeAt(0)));
 let name=code;
 try{name=new Intl.DisplayNames(['pt-BR'],{type:'region'}).of(code)||code}catch{}
 return flag+' '+name
}
function regionTitle(text){
 const split=text.indexOf(' ');
 return '<span class="flag" aria-hidden="true">'+esc(text.slice(0,split))+'</span> '+esc(text.slice(split+1))
}
function filterPage(){
 const s=selectedProfile,n=filterProfiles[s][0],cfg=data.policies?.[s],t=data.routing.tunnel;
 const running=data.stacks[s].apps.some(k=>data.records[ids(s,k)]?.running);
 let h='<div class="gv"><div class="spread"><h1>Blocky</h1>'+profileMenu()+'</div>';
 if(!cfg||cfg.error)return h+activity()+'<section><h2>Blocky + '+n+'</h2><p>'+esc(cfg?.error||'Instale a suíte para configurar o AdBlock e os servidores DNS deste perfil.')+'</p>'+link('Voltar à conexão','connection')+'</section></div>';
 const locked=running||!available()||data.routing.session.managed;
 const select=(id,label,values,val)=>'<label>'+label+'<select id="'+id+'" class="full">'+values.map(([v,l])=>'<option value="'+v+'" '+(val===v?'selected':'')+'>'+l+'</option>').join('')+'</select></label>';
 const providers=dnsCatalog,random=['parallel_best','random'].includes(cfg.strategy),chosen=random?cfg.providers:providers.slice(0,4).map(x=>x[0]);
 const active=t.active&&t.scope===s&&t.filter_ok;
 const heading='<div class="spread"><h2>Blocky + '+n+'</h2>'+(active?(t.path_ok?pill('Bloqueio observado via TUN'):neutral('Blocky local testado · TUN sem confirmação')):neutral(running?'Serviços locais ativos':'Configuração salva'))+'</div>';
 const note=cfg.advanced?'<div class="notice warn">Configuração personalizada detectada. O formulário mostra apenas opções reconhecidas. Salvar substituirá os dois arquivos após backup.</div>':cfg.legacy?'<div class="notice">O túnel usa zeroIP. Salve o filtro para atualizar o perfil anterior.</div>':'';
 const times=active?t.verified?.doh_ms:null;
 const performance=times&&Object.keys(times).length?'<section><h2>Tempo de resposta DoH</h2>'+Object.entries(times).map(([k,v])=>item(esc(dnsCatalog.find(x=>x[0]===k)?.[1]||k),neutral(Number.isFinite(v)?v+' ms':'Sem resposta'))).join('')+'<small>Consulta de example.org por provedor pelo transporte do túnel, com TLS e sem cache do Blocky. Medição do último teste manual.</small></section>':active?'<section><p>Teste a conexão para medir o tempo de resposta de cada provedor DoH.</p>'+link('Abrir conexão','connection')+'</section>':'';
 return h+activity()+performance+'<section>'+heading+note+
 (!locked&&!cfg.advanced?'<div class="actions">'+btn('Aplicar perfil recomendado','dns-defaults',s)+'</div><p class="caption">HaGeZi Pro + TIF Mini, quatro servidores DoH em modo automático, cache de até 250 mil entradas e renovação automática. Mantém os domínios que você permitiu e bloqueou.</p>':'')+
 (locked?'<div class="notice">'+(data.read_only?'Modo somente leitura.':running&&available()&&!data.routing.session.managed?'Pare a suíte para editar. '+btn('Parar suíte','stop',s):'Desconecte para editar. '+link('Abrir conexão','connection'))+'</div>':'')+
 '<fieldset class="policy" '+(locked?'disabled':'')+'><legend>Servidores upstream · DNS sobre HTTPS</legend><p>O Blocky envia consultas ao Sing-box, que acessa o servidor pelo '+n+'. Selecione como distribuir as consultas que passam pelo filtro e pelo cache.</p>'+
 select('strategy','Seleção de servidor',[['parallel_best','Automática · resposta mais rápida entre dois'],['random','Aleatória · um por consulta'],['strict','Ordem fixa · principal e reserva']],cfg.strategy||'strict')+
 '<div id="randomPool" '+(random?'':'hidden')+'><div class="pool">'+providers.map(([key,name])=>'<label><input type="checkbox" id="pool-'+key+'" '+(chosen.includes(key)?'checked':'')+'>'+name+'</label>').join('')+'</div><small>Marque pelo menos dois. Automática envia a consulta a dois provedores e usa a resposta mais rápida. Aleatória consulta um por vez, com reserva se houver falha. Os provedores podem aplicar filtros diferentes.</small></div>'+
 '<div id="strictPool" '+(random?'hidden':'')+'><div class="grid two">'+select('up1','Principal',providers,cfg.primary)+select('up2','Reserva',[['','Sem reserva'],...providers],cfg.secondary)+'</div></div>'+
 '<h3>Cache DNS</h3><label><input type="checkbox" id="prefetch" '+(cfg.prefetch?'checked':'')+'> Renovar entradas frequentes antes de expirar</label><div class="grid two"><label>TTL máximo em minutos<input id="ttl" type="number" min="1" max="1440" value="'+Number(cfg.ttl||60)+'"></label><label>Limite de entradas<input id="limit" type="number" min="100" max="250000" value="'+Number(cfg.limit||10000)+'"></label></div>'+
 '<h3>AdBlock</h3>'+select('adSource','Lista de bloqueio',[['basic','Básica · anúncios e rastreadores'],['hosts','Ampliada · básica + StevenBlack'],['hagezi','HaGeZi Pro + TIF Mini · anúncios e ameaças'],['custom','Somente meus domínios e controle']],cfg.list)+
 '<label><input type="checkbox" id="refreshLists"> Baixar novamente as listas</label><p class="caption">A lista local é reutilizada ao salvar. Novas listas são baixadas pela conexão atual. StevenBlack usa GitHub e HaGeZi usa jsDelivr. A cópia local atende ao proxy e ao túnel.'+(cfg.updated?' Última cópia · '+esc(cfg.updated.replace('T',' '))+' · '+Math.round(cfg.size/1024)+' KiB':'')+'</p>'+
 '<div class="grid two"><label>Bloquear · um domínio por linha<textarea id="denyDomains" spellcheck="false" placeholder="anuncios.exemplo.org">'+esc(cfg.deny)+'</textarea></label><label>Permitir · um domínio por linha<textarea id="allowDomains" spellcheck="false" placeholder="loja.exemplo.org">'+esc(cfg.allow)+'</textarea></label></div>'+
 (cfg.advanced?'<label><input type="checkbox" id="policyReplace"> Substituir configuração personalizada após backup</label>':'')+
 '<div class="actions">'+(locked?'':btn('Salvar filtro','save-filter',s,'','','primary')+btn('YAML avançado','edit',s,'blocky'))+'</div></fieldset></section>'+
 '<p>O Blocky aplica o filtro e o cache durante a conexão pelo túnel.</p></div>';
}

function tunnelSummary(){
 const t=data.routing.tunnel;
 if(!t.managed)return '';
 return '<div class="section">Roteamento transparente</div>'+list(row('<b>GuardVPN · '+esc(profiles[t.scope]?.[0]||t.scope)+'</b> '+pill(t.active?'TUN ativo':'Recuperação pendente',t.active)+'<p class="muted">O túnel usa contêineres temporários próprios. Não há kill switch: rotas mais específicas podem contornar a TUN e uma queda pode restaurar a saída direta.</p>',btn('Ver diagnóstico','nav','diagnosis')))+list(Object.entries(t.components||{}).map(([k,v])=>row('<b>'+esc(data.catalog[k]?.name||k)+'</b>'+statsHtml(data.records[ids(t.scope,k)]||{}),pill(v,v==='Em execução'))).join(''));
}
function connectionPage(diag){
 const {tunnel:t,dns:d,session:g}=data.routing,s=selectedProfile,n=t.scope==='proxy-tor'&&t.managed?'Tor clássico (legado)':filterProfiles[s][0],app=data.stacks[s],cfg=data.policies?.[s];
 const rows=z=>data.stacks[z].apps.map(k=>data.records[ids(z,k)]).filter(Boolean);
 const ready=z=>rows(z).length===data.stacks[z].apps.length&&rows(z).every(x=>!x.incomplete);
 const managed=t.managed||g.managed||d.managed;
 const old=Object.values(data.records).filter(x=>!x.tunnel_only&&transport(x.scope,x.key)&&(x.running||x.autostart));
 const seen=t.active?t.verified:null,geo=seen?.geo,country=region(geo?.country||seen?.country);
 const different=geo?.ip&&seen?.ip&&geo.ip!==seen.ip;
 const geoInfo=(geo?.dbip?' · <a href="https://db-ip.com/" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP</a>':'')+(seen?.geo_note?'<br>'+esc(seen.geo_note):'');
 const countryNote=geo?.registered?'País de registro da rede (estimativa)':different?'Geolocalização estimada de outra saída':'Geolocalização estimada do IP testado';
 const torGeoNote=s==='proxy-arti'&&seen?'<br>Tor pode escolher outra saída para cada destino; o país acima não descreve necessariamente esta aba ou um teste externo. Bases de geolocalização também podem divergir.':'';
 const physical=t.egress?.['4']?.dev||t.egress?.['6']?.dev;
 let title=t.active?n+' conectado':t.managed?'Recuperação pendente':'Desconectado';
 let info='',controls='';
 if(t.managed){
   if(!t.active)info=t.reason;
   else if(t.scope==='guardvpn')info='Psiphon · túnel TCP e filtro DNS do Blocky';
   else if(t.scope==='proxy-arti')info=t.transport==='obfs4'?'Lyrebird · obfs4 em execução':'Arti direto · sem ponte';
   else if(t.scope==='guardvpn-fx')info='Firefox VPN · túnel transparente TCP (portas 80/443/8080/8443)';
   if(t.active&&t.diagnostic)info=t.diagnostic;
   if(!data.read_only)controls=btn(t.active?'Desconectar':'Recuperar conexão','tun-stop','','','','primary')+(t.active?btn('Testar conexão','tun-test'):'');
 }else if(g.managed){
   info='Encerre a configuração antiga do GNOME pelo terminal com '+(data.recovery_command||'priv-manager')+' --restore-proxy.';
 }else if(d.managed){
   info='Desative o DNS Guard para usar o Blocky do túnel.';
   if(!data.read_only)controls=btn('Desativar DNS Guard','dns-stop');
 }else if(old.length){
   info=old.some(x=>x.scope==='guardvpn')?'Pare o Psiphon e desative o início automático antes de conectar o túnel.':'Pare os serviços antigos e desative o início automático em Serviços.';
   controls=link('Abrir serviços','services');
 }else if(data.capabilities.mac){
   info='O roteamento transparente requer Linux e NetworkManager. Os aplicativos DNS continuam disponíveis.';
   controls=link('Aplicativos DNS','dnsapps');
 }else if(!ready(s)){
   info='Inclui '+(s==='guardvpn'?'Psiphon':s==='guardvpn-fx'?'Firefox VPN':'Arti, Lyrebird')+', Sing-box e Blocky com filtro de anúncios e cache DNS.';
   if(available()&&!rows(s).some(x=>x.incomplete))controls=btn(s==='guardvpn'?'Instalar Psiphon':s==='guardvpn-fx'?'Instalar Firefox VPN':'Instalar Arti + Lyrebird','install',s,'','','primary');
 }else if(t.ready&&t.scopes?.includes(s)){
   info=s==='guardvpn'?'O túnel encaminha TCP pelo Psiphon. A lista inicial de servidores é obtida pela rede original.':s==='guardvpn-fx'?'Túnel transparente TCP (portas 80, 443, 8080 e 8443). Requer conta Firefox.':'O túnel encaminha tráfego TCP pela rede Tor.';
   if(available()&&s==='guardvpn')controls=btn('Conectar Psiphon','tun-start',s,'','','primary');
   else if(available()&&s==='guardvpn-fx')controls=btn('Conectar Firefox VPN','tun-start',s,'','','primary');
   else if(available()){
     const pt=data.records[ids(s,'arti')]?.lyrebird;
     controls=(pt?(t.arti_bridges_saved?btn('Conectar com Lyrebird','tun-start',s,'obfs4','','primary')+btn('Alterar pontes','bridge-open',s):btn('Adicionar pontes','bridge-open',s,'','','primary')):btn('Atualizar Arti para incluir Lyrebird','update',s,'arti','','primary'))+btn('Conectar sem ponte','tun-start',s);
   }
 }else{
   info=t.reason||'Confira os requisitos de rede.';controls=link('Ver requisitos','environment');
 }
 if(data.online_country&&ready(s)&&!managed&&!data.capabilities.mac)info+=' O túnel pode baixar a base mensal DB-IP Lite e consultar country.is se necessário.';
 if(s==='proxy-arti'&&ready(s)&&!managed&&!t.ready&&available()&&!data.records[ids(s,'arti')]?.lyrebird&&!data.capabilities.mac)controls+=btn('Atualizar Arti para incluir Lyrebird','update',s,'arti');
 if(s==='guardvpn-fx'&&available()&&!managed&&data.stacks[s]&&rows(s).length===data.stacks[s].apps.length)controls+=btn('Conta…','fx-account',s);
 if(rows(s).length&&available())controls+=btn('Gerenciar','stack-manage',s);
 const picker='<section class="picker"><h2>Escolha como se conectar</h2><div class="profiles modes">'+Object.entries(filterProfiles).map(([z,[name,detail]])=>'<button class="profile '+(s===z?'chosen':'')+'" data-action="choose" data-scope="'+z+'" aria-pressed="'+(s===z)+'" '+(managed?'disabled':'')+'><span class="spread"><strong>'+name+'</strong><i class="ring"></i></span><small>'+(profiles[z]?(z==='guardvpn-fx'?'Túnel transparente · ':'Túnel TCP · ')+detail:detail)+' · '+(ready(z)?'Instalado':rows(z).length?'Incompleto':'Não instalado')+'</small></button>').join('')+'</div></section>';
 const h='<div class="gv"><div class="spread"><h1>'+(diag?'Diagnóstico':'GuardVPN')+'</h1>'+(diag?link('Voltar','connection'):'<small>'+'Roteamento transparente'+'</small>')+'</div>';
 const checks=item('Túnel',t.active?pill('Ativo'):neutral('Inativo'))+item(s==='guardvpn'?'Saída Psiphon':s==='guardvpn-fx'?'Saída Firefox VPN':'Saída Tor',seen?pill('Verificada'):neutral(t.diagnostic?'Inconclusivo':'Sem teste'))+item('Blocky',t.active&&t.filter_ok?(t.path_ok?pill('Bloqueio via TUN observado'):neutral('Teste local OK · TUN sem confirmação')):neutral('Sem teste'))+item('Cache DNS',t.active&&t.cache_ok?pill('Acerto observado'):neutral('Sem confirmação'));
 const parts=[['Cliente',n],['Protocolo',t.transport==='obfs4'?'TUN · TCP · obfs4':t.transport==='firefoxvpn'?'TUN · TCP · portas 80/443/8080/8443':'TUN · TCP'],['Saída',physical||'Indisponível'],['DNS','Blocky · DoH']];
 if(diag)return h+'<section><h2>'+esc(title)+'</h2>'+checks+geoInfo+item('Interface',esc(t.device||'—'))+item('Saída IPv4',esc(t.egress?.['4']?.dev||'—'))+item('Saída IPv6',esc(t.egress?.['6']?.dev||'—'))+'<p>'+esc(info)+'</p><div class="actions">'+controls+'</div></section><section><h2>Requisitos do túnel</h2>'+[['TUN',t.tun_device],['NetworkManager',t.nmcli],['Pasta',t.pasta],['Tun2proxy',t.tun2proxy]].map(([key,v])=>item(key,v?pill('Detectado'):neutral('Ausente'))).join('')+'<p>Se o túnel cair, os aplicativos podem voltar à saída direta.</p></section></div>';

 const labels=cfg?.providers||[cfg?.primary,cfg?.secondary].filter(Boolean);
 const body='<section class="hero"><div class="left">'+(seen?pill(title):neutral(title))+'<div class="title">'+(country?regionTitle(country):esc(d.managed?'DNS Guard':n))+'</div>'+
 (Number.isFinite(seen?.https_ms)?'<p>Teste HTTPS · '+esc(seen.protocol)+' · '+seen.https_ms+' ms'+(Number.isFinite(seen.control_ms)?'<br>Bloqueio local do Blocky · '+seen.control_ms+' ms':'')+'</p>':'')+
 (seen?'<small>'+(country?countryNote+' · '+esc(geo?.source||'Simulação'):'País indisponível')+' · IP '+esc(geo?.ip||seen.ip||'indisponível')+' · '+esc(seen.time)+geoInfo+torGeoNote+'</small>'+((geo?.ip||seen.ip)?'<details><summary>Mostrar IP</summary>'+'Teste HTTPS · '+esc(seen.ip||geo?.ip)+(different?'<p>Outra saída observada · '+esc(geo.ip)+' · '+esc(region(geo.country))+'</p>':'')+'</details>':''):'')+
 (info?'<p>'+esc(info)+'</p>':'')+'<div class="actions">'+controls+'</div></div><div class="gmap"><svg viewBox="0 0 590 250" aria-label="Mapa ilustrativo da saída" role="img"><defs><pattern id="dots" width="5" height="5" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.55" fill="var(--dots)"/></pattern></defs><g fill="url(#dots)"><path d="M160 5h5v5h-5Z M165 5h5v5h-5Z M170 5h5v5h-5Z M175 5h5v5h-5Z M180 5h5v5h-5Z M185 5h5v5h-5Z M190 5h5v5h-5Z M220 5h5v5h-5Z M225 5h5v5h-5Z M230 5h5v5h-5Z M235 5h5v5h-5Z M240 5h5v5h-5Z M245 5h5v5h-5Z M250 5h5v5h-5Z M255 5h5v5h-5Z M140 10h5v5h-5Z M145 10h5v5h-5Z M150 10h5v5h-5Z M155 10h5v5h-5Z M160 10h5v5h-5Z M165 10h5v5h-5Z M170 10h5v5h-5Z M190 10h5v5h-5Z M195 10h5v5h-5Z M200 10h5v5h-5Z M205 10h5v5h-5Z M210 10h5v5h-5Z M215 10h5v5h-5Z M220 10h5v5h-5Z M225 10h5v5h-5Z M230 10h5v5h-5Z M235 10h5v5h-5Z M240 10h5v5h-5Z M245 10h5v5h-5Z M250 10h5v5h-5Z M255 10h5v5h-5Z M260 10h5v5h-5Z M320 10h5v5h-5Z M330 10h5v5h-5Z M335 10h5v5h-5Z M450 10h5v5h-5Z M455 10h5v5h-5Z M95 15h5v5h-5Z M100 15h5v5h-5Z M130 15h5v5h-5Z M135 15h5v5h-5Z M140 15h5v5h-5Z M145 15h5v5h-5Z M150 15h5v5h-5Z M160 15h5v5h-5Z M180 15h5v5h-5Z M185 15h5v5h-5Z M190 15h5v5h-5Z M195 15h5v5h-5Z M200 15h5v5h-5Z M205 15h5v5h-5Z M210 15h5v5h-5Z M215 15h5v5h-5Z M220 15h5v5h-5Z M225 15h5v5h-5Z M230 15h5v5h-5Z M235 15h5v5h-5Z M240 15h5v5h-5Z M245 15h5v5h-5Z M250 15h5v5h-5Z M255 15h5v5h-5Z M400 15h5v5h-5Z M405 15h5v5h-5Z M460 15h5v5h-5Z M465 15h5v5h-5Z M470 15h5v5h-5Z M475 15h5v5h-5Z M90 20h5v5h-5Z M95 20h5v5h-5Z M100 20h5v5h-5Z M120 20h5v5h-5Z M130 20h5v5h-5Z M140 20h5v5h-5Z M150 20h5v5h-5Z M155 20h5v5h-5Z M165 20h5v5h-5Z M205 20h5v5h-5Z M210 20h5v5h-5Z M215 20h5v5h-5Z M220 20h5v5h-5Z M225 20h5v5h-5Z M230 20h5v5h-5Z M235 20h5v5h-5Z M240 20h5v5h-5Z M245 20h5v5h-5Z M250 20h5v5h-5Z M255 20h5v5h-5Z M385 20h5v5h-5Z M425 20h5v5h-5Z M430 20h5v5h-5Z M435 20h5v5h-5Z M440 20h5v5h-5Z M445 20h5v5h-5Z M450 20h5v5h-5Z M455 20h5v5h-5Z M460 20h5v5h-5Z M465 20h5v5h-5Z M475 20h5v5h-5Z M480 20h5v5h-5Z M485 20h5v5h-5Z M495 20h5v5h-5Z M525 20h5v5h-5Z M30 25h5v5h-5Z M35 25h5v5h-5Z M40 25h5v5h-5Z M110 25h5v5h-5Z M115 25h5v5h-5Z M120 25h5v5h-5Z M135 25h5v5h-5Z M140 25h5v5h-5Z M150 25h5v5h-5Z M155 25h5v5h-5Z M160 25h5v5h-5Z M165 25h5v5h-5Z M170 25h5v5h-5Z M180 25h5v5h-5Z M205 25h5v5h-5Z M210 25h5v5h-5Z M215 25h5v5h-5Z M220 25h5v5h-5Z M225 25h5v5h-5Z M230 25h5v5h-5Z M235 25h5v5h-5Z M240 25h5v5h-5Z M245 25h5v5h-5Z M255 25h5v5h-5Z M335 25h5v5h-5Z M340 25h5v5h-5Z M405 25h5v5h-5Z M410 25h5v5h-5Z M415 25h5v5h-5Z M420 25h5v5h-5Z M425 25h5v5h-5Z M430 25h5v5h-5Z M435 25h5v5h-5Z M440 25h5v5h-5Z M445 25h5v5h-5Z M450 25h5v5h-5Z M455 25h5v5h-5Z M460 25h5v5h-5Z M465 25h5v5h-5Z M470 25h5v5h-5Z M475 25h5v5h-5Z M480 25h5v5h-5Z M485 25h5v5h-5Z M490 25h5v5h-5Z M495 25h5v5h-5Z M500 25h5v5h-5Z M505 25h5v5h-5Z M510 25h5v5h-5Z M515 25h5v5h-5Z M520 25h5v5h-5Z M525 25h5v5h-5Z M530 25h5v5h-5Z M535 25h5v5h-5Z M540 25h5v5h-5Z M545 25h5v5h-5Z M550 25h5v5h-5Z M0 30h5v5h-5Z M5 30h5v5h-5Z M25 30h5v5h-5Z M30 30h5v5h-5Z M35 30h5v5h-5Z M40 30h5v5h-5Z M45 30h5v5h-5Z M50 30h5v5h-5Z M55 30h5v5h-5Z M60 30h5v5h-5Z M65 30h5v5h-5Z M70 30h5v5h-5Z M75 30h5v5h-5Z M80 30h5v5h-5Z M85 30h5v5h-5Z M90 30h5v5h-5Z M95 30h5v5h-5Z M100 30h5v5h-5Z M105 30h5v5h-5Z M110 30h5v5h-5Z M115 30h5v5h-5Z M120 30h5v5h-5Z M125 30h5v5h-5Z M130 30h5v5h-5Z M140 30h5v5h-5Z M145 30h5v5h-5Z M155 30h5v5h-5Z M175 30h5v5h-5Z M180 30h5v5h-5Z M185 30h5v5h-5Z M205 30h5v5h-5Z M215 30h5v5h-5Z M220 30h5v5h-5Z M225 30h5v5h-5Z M230 30h5v5h-5Z M235 30h5v5h-5Z M320 30h5v5h-5Z M325 30h5v5h-5Z M330 30h5v5h-5Z M335 30h5v5h-5Z M340 30h5v5h-5Z M345 30h5v5h-5Z M350 30h5v5h-5Z M355 30h5v5h-5Z M365 30h5v5h-5Z M375 30h5v5h-5Z M380 30h5v5h-5Z M385 30h5v5h-5Z M390 30h5v5h-5Z M395 30h5v5h-5Z M400 30h5v5h-5Z M405 30h5v5h-5Z M410 30h5v5h-5Z M415 30h5v5h-5Z M420 30h5v5h-5Z M425 30h5v5h-5Z M430 30h5v5h-5Z M435 30h5v5h-5Z M440 30h5v5h-5Z M445 30h5v5h-5Z M450 30h5v5h-5Z M455 30h5v5h-5Z M460 30h5v5h-5Z M465 30h5v5h-5Z M470 30h5v5h-5Z M475 30h5v5h-5Z M480 30h5v5h-5Z M485 30h5v5h-5Z M490 30h5v5h-5Z M495 30h5v5h-5Z M500 30h5v5h-5Z M505 30h5v5h-5Z M510 30h5v5h-5Z M515 30h5v5h-5Z M520 30h5v5h-5Z M525 30h5v5h-5Z M530 30h5v5h-5Z M535 30h5v5h-5Z M540 30h5v5h-5Z M545 30h5v5h-5Z M550 30h5v5h-5Z M555 30h5v5h-5Z M560 30h5v5h-5Z M565 30h5v5h-5Z M570 30h5v5h-5Z M575 30h5v5h-5Z M580 30h5v5h-5Z M585 30h5v5h-5Z M25 35h5v5h-5Z M30 35h5v5h-5Z M35 35h5v5h-5Z M40 35h5v5h-5Z M45 35h5v5h-5Z M50 35h5v5h-5Z M55 35h5v5h-5Z M60 35h5v5h-5Z M65 35h5v5h-5Z M70 35h5v5h-5Z M75 35h5v5h-5Z M80 35h5v5h-5Z M85 35h5v5h-5Z M90 35h5v5h-5Z M95 35h5v5h-5Z M100 35h5v5h-5Z M105 35h5v5h-5Z M110 35h5v5h-5Z M115 35h5v5h-5Z M120 35h5v5h-5Z M125 35h5v5h-5Z M130 35h5v5h-5Z M135 35h5v5h-5Z M140 35h5v5h-5Z M145 35h5v5h-5Z M155 35h5v5h-5Z M165 35h5v5h-5Z M170 35h5v5h-5Z M175 35h5v5h-5Z M180 35h5v5h-5Z M185 35h5v5h-5Z M210 35h5v5h-5Z M215 35h5v5h-5Z M220 35h5v5h-5Z M225 35h5v5h-5Z M260 35h5v5h-5Z M265 35h5v5h-5Z M315 35h5v5h-5Z M320 35h5v5h-5Z M325 35h5v5h-5Z M335 35h5v5h-5Z M340 35h5v5h-5Z M345 35h5v5h-5Z M355 35h5v5h-5Z M360 35h5v5h-5Z M365 35h5v5h-5Z M370 35h5v5h-5Z M375 35h5v5h-5Z M380 35h5v5h-5Z M385 35h5v5h-5Z M390 35h5v5h-5Z M395 35h5v5h-5Z M400 35h5v5h-5Z M405 35h5v5h-5Z M410 35h5v5h-5Z M415 35h5v5h-5Z M420 35h5v5h-5Z M425 35h5v5h-5Z M430 35h5v5h-5Z M435 35h5v5h-5Z M440 35h5v5h-5Z M445 35h5v5h-5Z M450 35h5v5h-5Z M455 35h5v5h-5Z M460 35h5v5h-5Z M465 35h5v5h-5Z M470 35h5v5h-5Z M475 35h5v5h-5Z M480 35h5v5h-5Z M485 35h5v5h-5Z M490 35h5v5h-5Z M495 35h5v5h-5Z M500 35h5v5h-5Z M505 35h5v5h-5Z M510 35h5v5h-5Z M515 35h5v5h-5Z M520 35h5v5h-5Z M525 35h5v5h-5Z M530 35h5v5h-5Z M535 35h5v5h-5Z M540 35h5v5h-5Z M545 35h5v5h-5Z M550 35h5v5h-5Z M555 35h5v5h-5Z M560 35h5v5h-5Z M565 35h5v5h-5Z M570 35h5v5h-5Z M575 35h5v5h-5Z M580 35h5v5h-5Z M25 40h5v5h-5Z M30 40h5v5h-5Z M35 40h5v5h-5Z M40 40h5v5h-5Z M45 40h5v5h-5Z M50 40h5v5h-5Z M55 40h5v5h-5Z M60 40h5v5h-5Z M65 40h5v5h-5Z M70 40h5v5h-5Z M75 40h5v5h-5Z M80 40h5v5h-5Z M85 40h5v5h-5Z M90 40h5v5h-5Z M95 40h5v5h-5Z M100 40h5v5h-5Z M105 40h5v5h-5Z M110 40h5v5h-5Z M115 40h5v5h-5Z M120 40h5v5h-5Z M125 40h5v5h-5Z M130 40h5v5h-5Z M135 40h5v5h-5Z M170 40h5v5h-5Z M215 40h5v5h-5Z M220 40h5v5h-5Z M305 40h5v5h-5Z M310 40h5v5h-5Z M315 40h5v5h-5Z M320 40h5v5h-5Z M330 40h5v5h-5Z M335 40h5v5h-5Z M340 40h5v5h-5Z M345 40h5v5h-5Z M350 40h5v5h-5Z M355 40h5v5h-5Z M360 40h5v5h-5Z M365 40h5v5h-5Z M370 40h5v5h-5Z M375 40h5v5h-5Z M380 40h5v5h-5Z M385 40h5v5h-5Z M390 40h5v5h-5Z M395 40h5v5h-5Z M400 40h5v5h-5Z M405 40h5v5h-5Z M410 40h5v5h-5Z M415 40h5v5h-5Z M420 40h5v5h-5Z M425 40h5v5h-5Z M430 40h5v5h-5Z M435 40h5v5h-5Z M440 40h5v5h-5Z M445 40h5v5h-5Z M450 40h5v5h-5Z M455 40h5v5h-5Z M460 40h5v5h-5Z M465 40h5v5h-5Z M470 40h5v5h-5Z M475 40h5v5h-5Z M480 40h5v5h-5Z M485 40h5v5h-5Z M490 40h5v5h-5Z M495 40h5v5h-5Z M500 40h5v5h-5Z M505 40h5v5h-5Z M510 40h5v5h-5Z M515 40h5v5h-5Z M520 40h5v5h-5Z M525 40h5v5h-5Z M530 40h5v5h-5Z M535 40h5v5h-5Z M540 40h5v5h-5Z M545 40h5v5h-5Z M555 40h5v5h-5Z M565 40h5v5h-5Z M570 40h5v5h-5Z M575 40h5v5h-5Z M35 45h5v5h-5Z M40 45h5v5h-5Z M70 45h5v5h-5Z M75 45h5v5h-5Z M80 45h5v5h-5Z M85 45h5v5h-5Z M90 45h5v5h-5Z M95 45h5v5h-5Z M100 45h5v5h-5Z M105 45h5v5h-5Z M110 45h5v5h-5Z M115 45h5v5h-5Z M120 45h5v5h-5Z M125 45h5v5h-5Z M130 45h5v5h-5Z M135 45h5v5h-5Z M165 45h5v5h-5Z M170 45h5v5h-5Z M175 45h5v5h-5Z M180 45h5v5h-5Z M185 45h5v5h-5Z M285 45h5v5h-5Z M305 45h5v5h-5Z M315 45h5v5h-5Z M320 45h5v5h-5Z M330 45h5v5h-5Z M335 45h5v5h-5Z M340 45h5v5h-5Z M345 45h5v5h-5Z M350 45h5v5h-5Z M355 45h5v5h-5Z M360 45h5v5h-5Z M365 45h5v5h-5Z M370 45h5v5h-5Z M375 45h5v5h-5Z M380 45h5v5h-5Z M385 45h5v5h-5Z M390 45h5v5h-5Z M395 45h5v5h-5Z M400 45h5v5h-5Z M405 45h5v5h-5Z M410 45h5v5h-5Z M415 45h5v5h-5Z M420 45h5v5h-5Z M425 45h5v5h-5Z M430 45h5v5h-5Z M435 45h5v5h-5Z M440 45h5v5h-5Z M445 45h5v5h-5Z M450 45h5v5h-5Z M455 45h5v5h-5Z M460 45h5v5h-5Z M465 45h5v5h-5Z M470 45h5v5h-5Z M475 45h5v5h-5Z M480 45h5v5h-5Z M485 45h5v5h-5Z M490 45h5v5h-5Z M495 45h5v5h-5Z M500 45h5v5h-5Z M505 45h5v5h-5Z M510 45h5v5h-5Z M515 45h5v5h-5Z M520 45h5v5h-5Z M555 45h5v5h-5Z M75 50h5v5h-5Z M80 50h5v5h-5Z M85 50h5v5h-5Z M90 50h5v5h-5Z M95 50h5v5h-5Z M100 50h5v5h-5Z M105 50h5v5h-5Z M110 50h5v5h-5Z M115 50h5v5h-5Z M120 50h5v5h-5Z M125 50h5v5h-5Z M130 50h5v5h-5Z M135 50h5v5h-5Z M140 50h5v5h-5Z M145 50h5v5h-5Z M150 50h5v5h-5Z M170 50h5v5h-5Z M175 50h5v5h-5Z M180 50h5v5h-5Z M185 50h5v5h-5Z M190 50h5v5h-5Z M285 50h5v5h-5Z M310 50h5v5h-5Z M315 50h5v5h-5Z M330 50h5v5h-5Z M335 50h5v5h-5Z M340 50h5v5h-5Z M345 50h5v5h-5Z M350 50h5v5h-5Z M355 50h5v5h-5Z M360 50h5v5h-5Z M365 50h5v5h-5Z M370 50h5v5h-5Z M375 50h5v5h-5Z M380 50h5v5h-5Z M385 50h5v5h-5Z M390 50h5v5h-5Z M395 50h5v5h-5Z M400 50h5v5h-5Z M405 50h5v5h-5Z M410 50h5v5h-5Z M415 50h5v5h-5Z M420 50h5v5h-5Z M425 50h5v5h-5Z M430 50h5v5h-5Z M435 50h5v5h-5Z M440 50h5v5h-5Z M445 50h5v5h-5Z M450 50h5v5h-5Z M455 50h5v5h-5Z M460 50h5v5h-5Z M465 50h5v5h-5Z M470 50h5v5h-5Z M475 50h5v5h-5Z M480 50h5v5h-5Z M485 50h5v5h-5Z M490 50h5v5h-5Z M495 50h5v5h-5Z M500 50h5v5h-5Z M505 50h5v5h-5Z M510 50h5v5h-5Z M515 50h5v5h-5Z M550 50h5v5h-5Z M555 50h5v5h-5Z M85 55h5v5h-5Z M90 55h5v5h-5Z M95 55h5v5h-5Z M100 55h5v5h-5Z M105 55h5v5h-5Z M110 55h5v5h-5Z M115 55h5v5h-5Z M120 55h5v5h-5Z M125 55h5v5h-5Z M130 55h5v5h-5Z M135 55h5v5h-5Z M140 55h5v5h-5Z M145 55h5v5h-5Z M150 55h5v5h-5Z M155 55h5v5h-5Z M165 55h5v5h-5Z M170 55h5v5h-5Z M175 55h5v5h-5Z M180 55h5v5h-5Z M185 55h5v5h-5Z M190 55h5v5h-5Z M195 55h5v5h-5Z M200 55h5v5h-5Z M280 55h5v5h-5Z M290 55h5v5h-5Z M295 55h5v5h-5Z M305 55h5v5h-5Z M310 55h5v5h-5Z M315 55h5v5h-5Z M320 55h5v5h-5Z M325 55h5v5h-5Z M330 55h5v5h-5Z M335 55h5v5h-5Z M340 55h5v5h-5Z M345 55h5v5h-5Z M350 55h5v5h-5Z M355 55h5v5h-5Z M360 55h5v5h-5Z M365 55h5v5h-5Z M370 55h5v5h-5Z M375 55h5v5h-5Z M380 55h5v5h-5Z M385 55h5v5h-5Z M390 55h5v5h-5Z M395 55h5v5h-5Z M400 55h5v5h-5Z M405 55h5v5h-5Z M410 55h5v5h-5Z M415 55h5v5h-5Z M420 55h5v5h-5Z M425 55h5v5h-5Z M430 55h5v5h-5Z M435 55h5v5h-5Z M440 55h5v5h-5Z M445 55h5v5h-5Z M450 55h5v5h-5Z M455 55h5v5h-5Z M460 55h5v5h-5Z M465 55h5v5h-5Z M470 55h5v5h-5Z M475 55h5v5h-5Z M480 55h5v5h-5Z M485 55h5v5h-5Z M490 55h5v5h-5Z M495 55h5v5h-5Z M500 55h5v5h-5Z M505 55h5v5h-5Z M510 55h5v5h-5Z M515 55h5v5h-5Z M520 55h5v5h-5Z M525 55h5v5h-5Z M550 55h5v5h-5Z M90 60h5v5h-5Z M95 60h5v5h-5Z M100 60h5v5h-5Z M105 60h5v5h-5Z M110 60h5v5h-5Z M115 60h5v5h-5Z M120 60h5v5h-5Z M125 60h5v5h-5Z M130 60h5v5h-5Z M135 60h5v5h-5Z M140 60h5v5h-5Z M145 60h5v5h-5Z M150 60h5v5h-5Z M155 60h5v5h-5Z M160 60h5v5h-5Z M165 60h5v5h-5Z M170 60h5v5h-5Z M175 60h5v5h-5Z M180 60h5v5h-5Z M190 60h5v5h-5Z M200 60h5v5h-5Z M290 60h5v5h-5Z M295 60h5v5h-5Z M300 60h5v5h-5Z M305 60h5v5h-5Z M310 60h5v5h-5Z M315 60h5v5h-5Z M320 60h5v5h-5Z M325 60h5v5h-5Z M330 60h5v5h-5Z M335 60h5v5h-5Z M340 60h5v5h-5Z M345 60h5v5h-5Z M350 60h5v5h-5Z M355 60h5v5h-5Z M360 60h5v5h-5Z M365 60h5v5h-5Z M370 60h5v5h-5Z M375 60h5v5h-5Z M380 60h5v5h-5Z M385 60h5v5h-5Z M390 60h5v5h-5Z M395 60h5v5h-5Z M400 60h5v5h-5Z M405 60h5v5h-5Z M410 60h5v5h-5Z M415 60h5v5h-5Z M420 60h5v5h-5Z M425 60h5v5h-5Z M430 60h5v5h-5Z M435 60h5v5h-5Z M440 60h5v5h-5Z M445 60h5v5h-5Z M450 60h5v5h-5Z M455 60h5v5h-5Z M460 60h5v5h-5Z M465 60h5v5h-5Z M470 60h5v5h-5Z M475 60h5v5h-5Z M480 60h5v5h-5Z M485 60h5v5h-5Z M490 60h5v5h-5Z M495 60h5v5h-5Z M500 60h5v5h-5Z M505 60h5v5h-5Z M510 60h5v5h-5Z M515 60h5v5h-5Z M520 60h5v5h-5Z M90 65h5v5h-5Z M95 65h5v5h-5Z M100 65h5v5h-5Z M105 65h5v5h-5Z M110 65h5v5h-5Z M115 65h5v5h-5Z M120 65h5v5h-5Z M125 65h5v5h-5Z M130 65h5v5h-5Z M135 65h5v5h-5Z M140 65h5v5h-5Z M145 65h5v5h-5Z M150 65h5v5h-5Z M155 65h5v5h-5Z M160 65h5v5h-5Z M165 65h5v5h-5Z M170 65h5v5h-5Z M175 65h5v5h-5Z M180 65h5v5h-5Z M185 65h5v5h-5Z M290 65h5v5h-5Z M295 65h5v5h-5Z M300 65h5v5h-5Z M305 65h5v5h-5Z M310 65h5v5h-5Z M315 65h5v5h-5Z M320 65h5v5h-5Z M325 65h5v5h-5Z M330 65h5v5h-5Z M335 65h5v5h-5Z M340 65h5v5h-5Z M345 65h5v5h-5Z M350 65h5v5h-5Z M355 65h5v5h-5Z M360 65h5v5h-5Z M365 65h5v5h-5Z M370 65h5v5h-5Z M380 65h5v5h-5Z M385 65h5v5h-5Z M390 65h5v5h-5Z M395 65h5v5h-5Z M400 65h5v5h-5Z M405 65h5v5h-5Z M410 65h5v5h-5Z M415 65h5v5h-5Z M420 65h5v5h-5Z M425 65h5v5h-5Z M430 65h5v5h-5Z M435 65h5v5h-5Z M440 65h5v5h-5Z M445 65h5v5h-5Z M450 65h5v5h-5Z M455 65h5v5h-5Z M460 65h5v5h-5Z M465 65h5v5h-5Z M470 65h5v5h-5Z M475 65h5v5h-5Z M480 65h5v5h-5Z M485 65h5v5h-5Z M490 65h5v5h-5Z M495 65h5v5h-5Z M500 65h5v5h-5Z M505 65h5v5h-5Z M510 65h5v5h-5Z M515 65h5v5h-5Z M525 65h5v5h-5Z M90 70h5v5h-5Z M95 70h5v5h-5Z M100 70h5v5h-5Z M105 70h5v5h-5Z M110 70h5v5h-5Z M115 70h5v5h-5Z M120 70h5v5h-5Z M125 70h5v5h-5Z M130 70h5v5h-5Z M135 70h5v5h-5Z M140 70h5v5h-5Z M145 70h5v5h-5Z M150 70h5v5h-5Z M155 70h5v5h-5Z M160 70h5v5h-5Z M165 70h5v5h-5Z M170 70h5v5h-5Z M175 70h5v5h-5Z M185 70h5v5h-5Z M280 70h5v5h-5Z M290 70h5v5h-5Z M295 70h5v5h-5Z M300 70h5v5h-5Z M310 70h5v5h-5Z M320 70h5v5h-5Z M325 70h5v5h-5Z M330 70h5v5h-5Z M335 70h5v5h-5Z M360 70h5v5h-5Z M365 70h5v5h-5Z M370 70h5v5h-5Z M380 70h5v5h-5Z M385 70h5v5h-5Z M390 70h5v5h-5Z M395 70h5v5h-5Z M400 70h5v5h-5Z M405 70h5v5h-5Z M410 70h5v5h-5Z M415 70h5v5h-5Z M420 70h5v5h-5Z M425 70h5v5h-5Z M430 70h5v5h-5Z M435 70h5v5h-5Z M440 70h5v5h-5Z M445 70h5v5h-5Z M450 70h5v5h-5Z M455 70h5v5h-5Z M460 70h5v5h-5Z M465 70h5v5h-5Z M470 70h5v5h-5Z M475 70h5v5h-5Z M480 70h5v5h-5Z M485 70h5v5h-5Z M490 70h5v5h-5Z M495 70h5v5h-5Z M500 70h5v5h-5Z M505 70h5v5h-5Z M510 70h5v5h-5Z M525 70h5v5h-5Z M530 70h5v5h-5Z M90 75h5v5h-5Z M95 75h5v5h-5Z M100 75h5v5h-5Z M105 75h5v5h-5Z M110 75h5v5h-5Z M115 75h5v5h-5Z M120 75h5v5h-5Z M125 75h5v5h-5Z M130 75h5v5h-5Z M135 75h5v5h-5Z M140 75h5v5h-5Z M145 75h5v5h-5Z M150 75h5v5h-5Z M155 75h5v5h-5Z M160 75h5v5h-5Z M165 75h5v5h-5Z M170 75h5v5h-5Z M280 75h5v5h-5Z M285 75h5v5h-5Z M290 75h5v5h-5Z M320 75h5v5h-5Z M325 75h5v5h-5Z M330 75h5v5h-5Z M340 75h5v5h-5Z M345 75h5v5h-5Z M350 75h5v5h-5Z M355 75h5v5h-5Z M360 75h5v5h-5Z M365 75h5v5h-5Z M370 75h5v5h-5Z M380 75h5v5h-5Z M385 75h5v5h-5Z M390 75h5v5h-5Z M395 75h5v5h-5Z M400 75h5v5h-5Z M405 75h5v5h-5Z M410 75h5v5h-5Z M415 75h5v5h-5Z M420 75h5v5h-5Z M425 75h5v5h-5Z M430 75h5v5h-5Z M435 75h5v5h-5Z M440 75h5v5h-5Z M445 75h5v5h-5Z M450 75h5v5h-5Z M455 75h5v5h-5Z M460 75h5v5h-5Z M465 75h5v5h-5Z M470 75h5v5h-5Z M475 75h5v5h-5Z M480 75h5v5h-5Z M485 75h5v5h-5Z M490 75h5v5h-5Z M495 75h5v5h-5Z M500 75h5v5h-5Z M95 80h5v5h-5Z M100 80h5v5h-5Z M105 80h5v5h-5Z M110 80h5v5h-5Z M115 80h5v5h-5Z M120 80h5v5h-5Z M125 80h5v5h-5Z M130 80h5v5h-5Z M135 80h5v5h-5Z M140 80h5v5h-5Z M145 80h5v5h-5Z M150 80h5v5h-5Z M155 80h5v5h-5Z M160 80h5v5h-5Z M165 80h5v5h-5Z M280 80h5v5h-5Z M285 80h5v5h-5Z M290 80h5v5h-5Z M315 80h5v5h-5Z M340 80h5v5h-5Z M345 80h5v5h-5Z M350 80h5v5h-5Z M355 80h5v5h-5Z M360 80h5v5h-5Z M365 80h5v5h-5Z M370 80h5v5h-5Z M385 80h5v5h-5Z M390 80h5v5h-5Z M395 80h5v5h-5Z M400 80h5v5h-5Z M405 80h5v5h-5Z M410 80h5v5h-5Z M415 80h5v5h-5Z M420 80h5v5h-5Z M425 80h5v5h-5Z M430 80h5v5h-5Z M435 80h5v5h-5Z M440 80h5v5h-5Z M445 80h5v5h-5Z M450 80h5v5h-5Z M455 80h5v5h-5Z M460 80h5v5h-5Z M465 80h5v5h-5Z M470 80h5v5h-5Z M475 80h5v5h-5Z M480 80h5v5h-5Z M485 80h5v5h-5Z M490 80h5v5h-5Z M500 80h5v5h-5Z M520 80h5v5h-5Z M100 85h5v5h-5Z M105 85h5v5h-5Z M110 85h5v5h-5Z M115 85h5v5h-5Z M120 85h5v5h-5Z M125 85h5v5h-5Z M130 85h5v5h-5Z M135 85h5v5h-5Z M140 85h5v5h-5Z M145 85h5v5h-5Z M150 85h5v5h-5Z M155 85h5v5h-5Z M160 85h5v5h-5Z M165 85h5v5h-5Z M285 85h5v5h-5Z M290 85h5v5h-5Z M295 85h5v5h-5Z M300 85h5v5h-5Z M305 85h5v5h-5Z M355 85h5v5h-5Z M360 85h5v5h-5Z M365 85h5v5h-5Z M370 85h5v5h-5Z M375 85h5v5h-5Z M380 85h5v5h-5Z M385 85h5v5h-5Z M390 85h5v5h-5Z M395 85h5v5h-5Z M400 85h5v5h-5Z M405 85h5v5h-5Z M410 85h5v5h-5Z M415 85h5v5h-5Z M420 85h5v5h-5Z M425 85h5v5h-5Z M430 85h5v5h-5Z M435 85h5v5h-5Z M440 85h5v5h-5Z M445 85h5v5h-5Z M450 85h5v5h-5Z M455 85h5v5h-5Z M460 85h5v5h-5Z M465 85h5v5h-5Z M470 85h5v5h-5Z M475 85h5v5h-5Z M480 85h5v5h-5Z M485 85h5v5h-5Z M500 85h5v5h-5Z M510 85h5v5h-5Z M515 85h5v5h-5Z M110 90h5v5h-5Z M115 90h5v5h-5Z M120 90h5v5h-5Z M125 90h5v5h-5Z M130 90h5v5h-5Z M135 90h5v5h-5Z M140 90h5v5h-5Z M145 90h5v5h-5Z M150 90h5v5h-5Z M155 90h5v5h-5Z M280 90h5v5h-5Z M285 90h5v5h-5Z M290 90h5v5h-5Z M295 90h5v5h-5Z M300 90h5v5h-5Z M305 90h5v5h-5Z M310 90h5v5h-5Z M315 90h5v5h-5Z M330 90h5v5h-5Z M335 90h5v5h-5Z M350 90h5v5h-5Z M355 90h5v5h-5Z M360 90h5v5h-5Z M365 90h5v5h-5Z M370 90h5v5h-5Z M375 90h5v5h-5Z M380 90h5v5h-5Z M385 90h5v5h-5Z M390 90h5v5h-5Z M395 90h5v5h-5Z M400 90h5v5h-5Z M405 90h5v5h-5Z M410 90h5v5h-5Z M415 90h5v5h-5Z M420 90h5v5h-5Z M425 90h5v5h-5Z M430 90h5v5h-5Z M435 90h5v5h-5Z M440 90h5v5h-5Z M445 90h5v5h-5Z M450 90h5v5h-5Z M455 90h5v5h-5Z M460 90h5v5h-5Z M465 90h5v5h-5Z M470 90h5v5h-5Z M475 90h5v5h-5Z M480 90h5v5h-5Z M485 90h5v5h-5Z M490 90h5v5h-5Z M110 95h5v5h-5Z M115 95h5v5h-5Z M120 95h5v5h-5Z M125 95h5v5h-5Z M130 95h5v5h-5Z M160 95h5v5h-5Z M275 95h5v5h-5Z M280 95h5v5h-5Z M285 95h5v5h-5Z M290 95h5v5h-5Z M295 95h5v5h-5Z M300 95h5v5h-5Z M305 95h5v5h-5Z M310 95h5v5h-5Z M315 95h5v5h-5Z M320 95h5v5h-5Z M325 95h5v5h-5Z M330 95h5v5h-5Z M335 95h5v5h-5Z M340 95h5v5h-5Z M345 95h5v5h-5Z M350 95h5v5h-5Z M355 95h5v5h-5Z M360 95h5v5h-5Z M365 95h5v5h-5Z M370 95h5v5h-5Z M380 95h5v5h-5Z M385 95h5v5h-5Z M390 95h5v5h-5Z M395 95h5v5h-5Z M400 95h5v5h-5Z M405 95h5v5h-5Z M410 95h5v5h-5Z M415 95h5v5h-5Z M420 95h5v5h-5Z M425 95h5v5h-5Z M430 95h5v5h-5Z M435 95h5v5h-5Z M440 95h5v5h-5Z M445 95h5v5h-5Z M450 95h5v5h-5Z M455 95h5v5h-5Z M460 95h5v5h-5Z M465 95h5v5h-5Z M470 95h5v5h-5Z M475 95h5v5h-5Z M480 95h5v5h-5Z M485 95h5v5h-5Z M490 95h5v5h-5Z M110 100h5v5h-5Z M115 100h5v5h-5Z M120 100h5v5h-5Z M125 100h5v5h-5Z M130 100h5v5h-5Z M160 100h5v5h-5Z M270 100h5v5h-5Z M275 100h5v5h-5Z M280 100h5v5h-5Z M285 100h5v5h-5Z M290 100h5v5h-5Z M295 100h5v5h-5Z M300 100h5v5h-5Z M305 100h5v5h-5Z M310 100h5v5h-5Z M315 100h5v5h-5Z M320 100h5v5h-5Z M325 100h5v5h-5Z M330 100h5v5h-5Z M335 100h5v5h-5Z M340 100h5v5h-5Z M345 100h5v5h-5Z M355 100h5v5h-5Z M360 100h5v5h-5Z M365 100h5v5h-5Z M370 100h5v5h-5Z M390 100h5v5h-5Z M395 100h5v5h-5Z M400 100h5v5h-5Z M405 100h5v5h-5Z M410 100h5v5h-5Z M415 100h5v5h-5Z M420 100h5v5h-5Z M425 100h5v5h-5Z M430 100h5v5h-5Z M435 100h5v5h-5Z M440 100h5v5h-5Z M445 100h5v5h-5Z M450 100h5v5h-5Z M455 100h5v5h-5Z M460 100h5v5h-5Z M465 100h5v5h-5Z M470 100h5v5h-5Z M475 100h5v5h-5Z M480 100h5v5h-5Z M485 100h5v5h-5Z M120 105h5v5h-5Z M125 105h5v5h-5Z M130 105h5v5h-5Z M155 105h5v5h-5Z M160 105h5v5h-5Z M270 105h5v5h-5Z M275 105h5v5h-5Z M280 105h5v5h-5Z M285 105h5v5h-5Z M290 105h5v5h-5Z M295 105h5v5h-5Z M300 105h5v5h-5Z M305 105h5v5h-5Z M310 105h5v5h-5Z M315 105h5v5h-5Z M320 105h5v5h-5Z M325 105h5v5h-5Z M330 105h5v5h-5Z M335 105h5v5h-5Z M340 105h5v5h-5Z M345 105h5v5h-5Z M350 105h5v5h-5Z M360 105h5v5h-5Z M365 105h5v5h-5Z M370 105h5v5h-5Z M375 105h5v5h-5Z M380 105h5v5h-5Z M385 105h5v5h-5Z M390 105h5v5h-5Z M410 105h5v5h-5Z M415 105h5v5h-5Z M420 105h5v5h-5Z M425 105h5v5h-5Z M430 105h5v5h-5Z M435 105h5v5h-5Z M440 105h5v5h-5Z M445 105h5v5h-5Z M450 105h5v5h-5Z M455 105h5v5h-5Z M460 105h5v5h-5Z M465 105h5v5h-5Z M470 105h5v5h-5Z M475 105h5v5h-5Z M490 105h5v5h-5Z M125 110h5v5h-5Z M130 110h5v5h-5Z M145 110h5v5h-5Z M175 110h5v5h-5Z M270 110h5v5h-5Z M275 110h5v5h-5Z M280 110h5v5h-5Z M285 110h5v5h-5Z M290 110h5v5h-5Z M295 110h5v5h-5Z M300 110h5v5h-5Z M305 110h5v5h-5Z M310 110h5v5h-5Z M315 110h5v5h-5Z M320 110h5v5h-5Z M325 110h5v5h-5Z M330 110h5v5h-5Z M335 110h5v5h-5Z M340 110h5v5h-5Z M345 110h5v5h-5Z M350 110h5v5h-5Z M360 110h5v5h-5Z M365 110h5v5h-5Z M370 110h5v5h-5Z M375 110h5v5h-5Z M380 110h5v5h-5Z M385 110h5v5h-5Z M415 110h5v5h-5Z M420 110h5v5h-5Z M425 110h5v5h-5Z M430 110h5v5h-5Z M450 110h5v5h-5Z M455 110h5v5h-5Z M460 110h5v5h-5Z M465 110h5v5h-5Z M135 115h5v5h-5Z M140 115h5v5h-5Z M145 115h5v5h-5Z M270 115h5v5h-5Z M275 115h5v5h-5Z M280 115h5v5h-5Z M285 115h5v5h-5Z M290 115h5v5h-5Z M295 115h5v5h-5Z M300 115h5v5h-5Z M305 115h5v5h-5Z M310 115h5v5h-5Z M315 115h5v5h-5Z M320 115h5v5h-5Z M325 115h5v5h-5Z M330 115h5v5h-5Z M335 115h5v5h-5Z M340 115h5v5h-5Z M345 115h5v5h-5Z M350 115h5v5h-5Z M355 115h5v5h-5Z M365 115h5v5h-5Z M370 115h5v5h-5Z M375 115h5v5h-5Z M415 115h5v5h-5Z M420 115h5v5h-5Z M425 115h5v5h-5Z M450 115h5v5h-5Z M455 115h5v5h-5Z M460 115h5v5h-5Z M465 115h5v5h-5Z M490 115h5v5h-5Z M150 120h5v5h-5Z M155 120h5v5h-5Z M270 120h5v5h-5Z M275 120h5v5h-5Z M280 120h5v5h-5Z M285 120h5v5h-5Z M290 120h5v5h-5Z M295 120h5v5h-5Z M300 120h5v5h-5Z M305 120h5v5h-5Z M310 120h5v5h-5Z M315 120h5v5h-5Z M320 120h5v5h-5Z M325 120h5v5h-5Z M330 120h5v5h-5Z M335 120h5v5h-5Z M340 120h5v5h-5Z M345 120h5v5h-5Z M350 120h5v5h-5Z M355 120h5v5h-5Z M360 120h5v5h-5Z M365 120h5v5h-5Z M415 120h5v5h-5Z M420 120h5v5h-5Z M445 120h5v5h-5Z M455 120h5v5h-5Z M460 120h5v5h-5Z M465 120h5v5h-5Z M470 120h5v5h-5Z M490 120h5v5h-5Z M495 120h5v5h-5Z M155 125h5v5h-5Z M170 125h5v5h-5Z M175 125h5v5h-5Z M180 125h5v5h-5Z M270 125h5v5h-5Z M275 125h5v5h-5Z M280 125h5v5h-5Z M285 125h5v5h-5Z M290 125h5v5h-5Z M295 125h5v5h-5Z M300 125h5v5h-5Z M305 125h5v5h-5Z M310 125h5v5h-5Z M315 125h5v5h-5Z M320 125h5v5h-5Z M325 125h5v5h-5Z M330 125h5v5h-5Z M335 125h5v5h-5Z M340 125h5v5h-5Z M345 125h5v5h-5Z M350 125h5v5h-5Z M355 125h5v5h-5Z M360 125h5v5h-5Z M370 125h5v5h-5Z M375 125h5v5h-5Z M420 125h5v5h-5Z M455 125h5v5h-5Z M465 125h5v5h-5Z M160 130h5v5h-5Z M165 130h5v5h-5Z M170 130h5v5h-5Z M175 130h5v5h-5Z M180 130h5v5h-5Z M185 130h5v5h-5Z M190 130h5v5h-5Z M195 130h5v5h-5Z M275 130h5v5h-5Z M280 130h5v5h-5Z M285 130h5v5h-5Z M290 130h5v5h-5Z M295 130h5v5h-5Z M300 130h5v5h-5Z M305 130h5v5h-5Z M310 130h5v5h-5Z M315 130h5v5h-5Z M320 130h5v5h-5Z M325 130h5v5h-5Z M330 130h5v5h-5Z M335 130h5v5h-5Z M340 130h5v5h-5Z M345 130h5v5h-5Z M350 130h5v5h-5Z M355 130h5v5h-5Z M360 130h5v5h-5Z M365 130h5v5h-5Z M370 130h5v5h-5Z M425 130h5v5h-5Z M170 135h5v5h-5Z M175 135h5v5h-5Z M180 135h5v5h-5Z M185 135h5v5h-5Z M190 135h5v5h-5Z M195 135h5v5h-5Z M200 135h5v5h-5Z M205 135h5v5h-5Z M280 135h5v5h-5Z M310 135h5v5h-5Z M315 135h5v5h-5Z M320 135h5v5h-5Z M325 135h5v5h-5Z M330 135h5v5h-5Z M335 135h5v5h-5Z M340 135h5v5h-5Z M345 135h5v5h-5Z M350 135h5v5h-5Z M355 135h5v5h-5Z M360 135h5v5h-5Z M365 135h5v5h-5Z M370 135h5v5h-5Z M450 135h5v5h-5Z M460 135h5v5h-5Z M480 135h5v5h-5Z M485 135h5v5h-5Z M165 140h5v5h-5Z M170 140h5v5h-5Z M175 140h5v5h-5Z M180 140h5v5h-5Z M185 140h5v5h-5Z M190 140h5v5h-5Z M195 140h5v5h-5Z M200 140h5v5h-5Z M205 140h5v5h-5Z M210 140h5v5h-5Z M310 140h5v5h-5Z M315 140h5v5h-5Z M320 140h5v5h-5Z M325 140h5v5h-5Z M330 140h5v5h-5Z M335 140h5v5h-5Z M340 140h5v5h-5Z M345 140h5v5h-5Z M350 140h5v5h-5Z M355 140h5v5h-5Z M360 140h5v5h-5Z M365 140h5v5h-5Z M455 140h5v5h-5Z M460 140h5v5h-5Z M475 140h5v5h-5Z M480 140h5v5h-5Z M485 140h5v5h-5Z M165 145h5v5h-5Z M170 145h5v5h-5Z M175 145h5v5h-5Z M180 145h5v5h-5Z M185 145h5v5h-5Z M190 145h5v5h-5Z M195 145h5v5h-5Z M200 145h5v5h-5Z M205 145h5v5h-5Z M210 145h5v5h-5Z M215 145h5v5h-5Z M310 145h5v5h-5Z M315 145h5v5h-5Z M320 145h5v5h-5Z M325 145h5v5h-5Z M330 145h5v5h-5Z M335 145h5v5h-5Z M340 145h5v5h-5Z M345 145h5v5h-5Z M350 145h5v5h-5Z M355 145h5v5h-5Z M360 145h5v5h-5Z M455 145h5v5h-5Z M460 145h5v5h-5Z M475 145h5v5h-5Z M480 145h5v5h-5Z M490 145h5v5h-5Z M510 145h5v5h-5Z M160 150h5v5h-5Z M165 150h5v5h-5Z M170 150h5v5h-5Z M175 150h5v5h-5Z M180 150h5v5h-5Z M185 150h5v5h-5Z M190 150h5v5h-5Z M195 150h5v5h-5Z M200 150h5v5h-5Z M205 150h5v5h-5Z M210 150h5v5h-5Z M215 150h5v5h-5Z M220 150h5v5h-5Z M225 150h5v5h-5Z M230 150h5v5h-5Z M315 150h5v5h-5Z M320 150h5v5h-5Z M325 150h5v5h-5Z M330 150h5v5h-5Z M335 150h5v5h-5Z M340 150h5v5h-5Z M345 150h5v5h-5Z M350 150h5v5h-5Z M355 150h5v5h-5Z M465 150h5v5h-5Z M520 150h5v5h-5Z M525 150h5v5h-5Z M530 150h5v5h-5Z M165 155h5v5h-5Z M170 155h5v5h-5Z M175 155h5v5h-5Z M180 155h5v5h-5Z M185 155h5v5h-5Z M190 155h5v5h-5Z M195 155h5v5h-5Z M200 155h5v5h-5Z M205 155h5v5h-5Z M210 155h5v5h-5Z M215 155h5v5h-5Z M220 155h5v5h-5Z M225 155h5v5h-5Z M230 155h5v5h-5Z M235 155h5v5h-5Z M315 155h5v5h-5Z M320 155h5v5h-5Z M325 155h5v5h-5Z M330 155h5v5h-5Z M335 155h5v5h-5Z M340 155h5v5h-5Z M345 155h5v5h-5Z M350 155h5v5h-5Z M355 155h5v5h-5Z M470 155h5v5h-5Z M475 155h5v5h-5Z M520 155h5v5h-5Z M525 155h5v5h-5Z M530 155h5v5h-5Z M165 160h5v5h-5Z M170 160h5v5h-5Z M175 160h5v5h-5Z M180 160h5v5h-5Z M185 160h5v5h-5Z M190 160h5v5h-5Z M195 160h5v5h-5Z M200 160h5v5h-5Z M205 160h5v5h-5Z M210 160h5v5h-5Z M215 160h5v5h-5Z M220 160h5v5h-5Z M225 160h5v5h-5Z M230 160h5v5h-5Z M315 160h5v5h-5Z M320 160h5v5h-5Z M325 160h5v5h-5Z M330 160h5v5h-5Z M335 160h5v5h-5Z M340 160h5v5h-5Z M345 160h5v5h-5Z M350 160h5v5h-5Z M355 160h5v5h-5Z M10 165h5v5h-5Z M170 165h5v5h-5Z M175 165h5v5h-5Z M180 165h5v5h-5Z M185 165h5v5h-5Z M190 165h5v5h-5Z M195 165h5v5h-5Z M200 165h5v5h-5Z M205 165h5v5h-5Z M210 165h5v5h-5Z M215 165h5v5h-5Z M220 165h5v5h-5Z M225 165h5v5h-5Z M315 165h5v5h-5Z M320 165h5v5h-5Z M325 165h5v5h-5Z M330 165h5v5h-5Z M335 165h5v5h-5Z M340 165h5v5h-5Z M345 165h5v5h-5Z M350 165h5v5h-5Z M355 165h5v5h-5Z M510 165h5v5h-5Z M515 165h5v5h-5Z M525 165h5v5h-5Z M175 170h5v5h-5Z M180 170h5v5h-5Z M185 170h5v5h-5Z M190 170h5v5h-5Z M195 170h5v5h-5Z M200 170h5v5h-5Z M205 170h5v5h-5Z M210 170h5v5h-5Z M215 170h5v5h-5Z M220 170h5v5h-5Z M225 170h5v5h-5Z M315 170h5v5h-5Z M320 170h5v5h-5Z M325 170h5v5h-5Z M330 170h5v5h-5Z M335 170h5v5h-5Z M340 170h5v5h-5Z M345 170h5v5h-5Z M350 170h5v5h-5Z M355 170h5v5h-5Z M370 170h5v5h-5Z M500 170h5v5h-5Z M505 170h5v5h-5Z M510 170h5v5h-5Z M515 170h5v5h-5Z M525 170h5v5h-5Z M530 170h5v5h-5Z M180 175h5v5h-5Z M185 175h5v5h-5Z M190 175h5v5h-5Z M195 175h5v5h-5Z M200 175h5v5h-5Z M205 175h5v5h-5Z M210 175h5v5h-5Z M215 175h5v5h-5Z M220 175h5v5h-5Z M225 175h5v5h-5Z M315 175h5v5h-5Z M320 175h5v5h-5Z M325 175h5v5h-5Z M330 175h5v5h-5Z M335 175h5v5h-5Z M340 175h5v5h-5Z M345 175h5v5h-5Z M350 175h5v5h-5Z M370 175h5v5h-5Z M495 175h5v5h-5Z M500 175h5v5h-5Z M505 175h5v5h-5Z M510 175h5v5h-5Z M515 175h5v5h-5Z M520 175h5v5h-5Z M525 175h5v5h-5Z M530 175h5v5h-5Z M570 175h5v5h-5Z M180 180h5v5h-5Z M185 180h5v5h-5Z M190 180h5v5h-5Z M195 180h5v5h-5Z M200 180h5v5h-5Z M205 180h5v5h-5Z M210 180h5v5h-5Z M215 180h5v5h-5Z M220 180h5v5h-5Z M320 180h5v5h-5Z M325 180h5v5h-5Z M330 180h5v5h-5Z M335 180h5v5h-5Z M340 180h5v5h-5Z M345 180h5v5h-5Z M350 180h5v5h-5Z M365 180h5v5h-5Z M370 180h5v5h-5Z M480 180h5v5h-5Z M485 180h5v5h-5Z M490 180h5v5h-5Z M495 180h5v5h-5Z M500 180h5v5h-5Z M505 180h5v5h-5Z M510 180h5v5h-5Z M515 180h5v5h-5Z M520 180h5v5h-5Z M525 180h5v5h-5Z M530 180h5v5h-5Z M535 180h5v5h-5Z M180 185h5v5h-5Z M185 185h5v5h-5Z M190 185h5v5h-5Z M195 185h5v5h-5Z M200 185h5v5h-5Z M205 185h5v5h-5Z M210 185h5v5h-5Z M320 185h5v5h-5Z M325 185h5v5h-5Z M330 185h5v5h-5Z M335 185h5v5h-5Z M340 185h5v5h-5Z M345 185h5v5h-5Z M480 185h5v5h-5Z M485 185h5v5h-5Z M490 185h5v5h-5Z M495 185h5v5h-5Z M500 185h5v5h-5Z M505 185h5v5h-5Z M510 185h5v5h-5Z M515 185h5v5h-5Z M520 185h5v5h-5Z M525 185h5v5h-5Z M530 185h5v5h-5Z M535 185h5v5h-5Z M540 185h5v5h-5Z M180 190h5v5h-5Z M185 190h5v5h-5Z M190 190h5v5h-5Z M195 190h5v5h-5Z M200 190h5v5h-5Z M205 190h5v5h-5Z M210 190h5v5h-5Z M320 190h5v5h-5Z M325 190h5v5h-5Z M330 190h5v5h-5Z M335 190h5v5h-5Z M340 190h5v5h-5Z M345 190h5v5h-5Z M485 190h5v5h-5Z M490 190h5v5h-5Z M495 190h5v5h-5Z M500 190h5v5h-5Z M505 190h5v5h-5Z M510 190h5v5h-5Z M515 190h5v5h-5Z M520 190h5v5h-5Z M525 190h5v5h-5Z M530 190h5v5h-5Z M535 190h5v5h-5Z M540 190h5v5h-5Z M180 195h5v5h-5Z M185 195h5v5h-5Z M190 195h5v5h-5Z M195 195h5v5h-5Z M200 195h5v5h-5Z M205 195h5v5h-5Z M325 195h5v5h-5Z M330 195h5v5h-5Z M335 195h5v5h-5Z M340 195h5v5h-5Z M485 195h5v5h-5Z M490 195h5v5h-5Z M495 195h5v5h-5Z M500 195h5v5h-5Z M505 195h5v5h-5Z M510 195h5v5h-5Z M515 195h5v5h-5Z M520 195h5v5h-5Z M525 195h5v5h-5Z M530 195h5v5h-5Z M535 195h5v5h-5Z M540 195h5v5h-5Z M175 200h5v5h-5Z M180 200h5v5h-5Z M185 200h5v5h-5Z M190 200h5v5h-5Z M195 200h5v5h-5Z M200 200h5v5h-5Z M325 200h5v5h-5Z M485 200h5v5h-5Z M515 200h5v5h-5Z M520 200h5v5h-5Z M525 200h5v5h-5Z M530 200h5v5h-5Z M535 200h5v5h-5Z M175 205h5v5h-5Z M180 205h5v5h-5Z M185 205h5v5h-5Z M190 205h5v5h-5Z M195 205h5v5h-5Z M525 205h5v5h-5Z M530 205h5v5h-5Z M535 205h5v5h-5Z M580 205h5v5h-5Z M175 210h5v5h-5Z M180 210h5v5h-5Z M185 210h5v5h-5Z M190 210h5v5h-5Z M580 210h5v5h-5Z M175 215h5v5h-5Z M180 215h5v5h-5Z M185 215h5v5h-5Z M575 215h5v5h-5Z M170 220h5v5h-5Z M175 220h5v5h-5Z M180 220h5v5h-5Z M570 220h5v5h-5Z M170 225h5v5h-5Z M175 225h5v5h-5Z M180 225h5v5h-5Z M175 230h5v5h-5Z"/></g></svg></div><div class="strip">'+parts.map(([l,v])=>'<div><small>'+l+'</small><b>'+esc(v)+'</b></div>').join('')+'</div></section>';
 return h+(t.managed&&t.scope==='proxy-tor'?'':picker)+body+'<div class="dash">'+activity()+'<section><div class="spread"><h2>Blocky</h2>'+link('Configurar','filterdns')+'</div>'+
 (cfg&&!cfg.error&&!cfg.advanced?item('Seleção DNS',neutral(cfg.strategy==='parallel_best'?'Automática':cfg.strategy==='random'?'Aleatória':'Ordem fixa'))+'<p>'+esc(labels.map(k=>dnsCatalog.find(a=>a[0]===k)?.[1].split(' · ')[0]).join(' · '))+'</p>'+item('Filtro pelo túnel',t.active?(t.path_ok?pill('Bloqueio observado'):neutral('Sem confirmação')):neutral('Desconectado'))+item('AdBlock',neutral(({basic:'Básica',custom:'Regras próprias',hosts:'StevenBlack',hagezi:'HaGeZi'})[cfg.list]||'Personalizada'))+item('Cache DNS · Blocky',neutral(cfg.cache?String(cfg.ttl||60)+' min máx.':'Sem confirmação')):'<p>Configuração do perfil indisponível.</p>')+'</section></div><section><div class="spread"><h2>Teste da conexão</h2>'+link('Diagnóstico','diagnosis')+'</div>'+checks+'</section></div>';

}
function available(){if(data?.routing?.dns?.managed)return false;return !!(data?.capabilities.rootless && data?.capabilities.cgroups==='v2' && !data?.read_only && !data?.routing?.tunnel?.managed)}
function transport(s,k){return !!profiles[s]||!!data.stacks[s]?.retired||(s==='individual'&&data.catalog[k]?.kind!=='DNS')}
function actionButtons(s,k,record,small=false){
 if(!available())return '';
 if(transport(s,k)){
  if(!record)return '';
  if(s==='proxy-tor'&&record.tunnel_only)return btn('Remover Tor clássico','remove',s,'','','danger');
  return (record.running?btn('Parar','stop',s,k):'')+(record.autostart?btn('Desativar login','disable',s,k):'')+(profiles[s]?btn('Gerenciar','stack-manage',s):btn('Desinstalar','remove',s,k,'','danger'));
 }

 if(!record)return btn('Instalar','install',s,k,'','primary')+((data.retained||[]).includes(ids(s,k))?btn('Apagar dados','purge-dialog',s,k,'','danger'):'');
 if(record.needs_repair)return btn('Iniciar','start',s,k,'','primary')+btn('Reparar','repair',s,k)+btn('Gerenciar','manage',s,k);
 if(record.status==='Incompleto')return btn('Desinstalar','remove',s,k,'','danger')+btn('Logs','logs',s,k);
 let a=record.running?btn('Parar','stop',s,k)+btn('Reiniciar','restart',s,k):btn('Iniciar','start',s,k,'','primary');
 if(record.mode==='quadlet')a+=btn(record.autostart?'Desativar login':'Ativar login',record.autostart?'disable':'enable',s,k);
 a+=btn('Gerenciar','manage',s,k);
 return a;
}
function statsHtml(r){return r.stats?'<div class="caption">CPU '+esc(r.stats.cpu_percent)+' · RAM '+esc(r.stats.mem_usage)+' · PIDs '+esc(r.stats.pids)+'</div>':''}
function portHtml(r){if(r.private_relay)return '<span class="chip">Interno · use o Sing-box</span>';let seen=new Set();return '<div class="ports">'+(r.ports||[]).filter(p=>{let id=p.host;if(seen.has(id))return false;seen.add(id);return true}).map(p=>'<span>'+esc(p.label)+' · '+esc(p.host)+'</span>').join('')+'</div>'}
function source(cat){return cat.image?'<span class="chip">Imagem OCI</span>':'<span class="chip">Build local</span>'}
function cardApp(k,c,dedicated=false){const r=data.records[k],chosen=dedicated&&pickedDNS()?.iid===k;
 const choose=dedicated&&data.routing.dns.candidates.some(c=>c.iid===k)?(chosen?pill('Selecionado'):btn('Selecionar DNS','choose-dns','individual',k)):'';
 return '<div class="card '+(chosen?'chosen':'')+'"><div class="cardtop"><div class="appicon">'+esc(c.name.slice(0,2).toUpperCase())+'</div>'+ (r?pill(r.status,r.running):pill('Não instalado',false))+'</div><div><h3>'+esc(c.name)+'</h3><p class="muted">'+esc(c.detail)+'</p></div><div class="ports">'+source(c)+'<span>'+esc(c.kind)+'</span></div>'+(r?portHtml(r):'<div class="caption">'+esc(c.image||c.base)+'</div>')+'<div class="actions">'+choose+actionButtons('individual',k,r)+(dedicated&&available()&&r&&!r.needs_repair&&r.status!=='Incompleto'?((r.running?btn('Testar','test','individual',k):'')+btn('Desinstalar','remove','individual',k,'','danger')):'')+'</div></div>'}
function stackCard(s,x){const rs=x.apps.map(k=>data.records[ids(s,k)]);const count=rs.filter(Boolean).length,running=rs.filter(r=>r?.running).length;
 if(x.retired)return '';
 if(profiles[s])return '<article class="card"><h3>'+esc(x.name)+'</h3><p>'+esc(x.detail)+'</p><div class="actions">'+(available()&&count<x.apps.length?btn('Instalar '+profiles[s][0],'install',s,'','','primary'):btn('Abrir GuardVPN','open-guard',s))+(count&&available()?btn('Gerenciar','stack-manage',s):'')+'</div></article>';
 let controls='';
 if(available()){
 if(count<x.apps.length)controls+=btn('Instalar stack','install',s,'','','primary');
 if(count===x.apps.length){
   if(running<count)controls+=btn('Iniciar','start',s,'','','primary');
   if(running)controls+=btn('Parar','stop',s)+btn('Reiniciar','restart',s);
   if(running===count)controls+=btn('Testar','test',s);
 }
 if(rs.some(r=>r?.needs_repair))controls+=btn('Reparar stack','repair',s);
 if(count)controls+=btn('Gerenciar','stack-manage',s);

 if(data.routing?.candidates.some(c=>c.scope===s)||data.routing?.dns?.candidates.some(c=>c.scope===s))controls+=btn('Roteamento','route-nav');
 }return '<article class="card"><div class="cardtop"><h3>'+esc(x.name)+'</h3>'+pill(running+'/'+x.apps.length+' ativos',running===x.apps.length)+'</div><p class="muted">'+esc(x.detail)+'</p>'+'<div class="stackflow">'+[...x.apps].reverse().map(k=>'<span class="chip">'+esc(data.catalog[k].name)+'</span>').join('<span class="muted">→</span>')+'</div><div class="caption">'+count+' de '+x.apps.length+' componentes registrados</div>'+(count?'<div class="caption">'+x.apps.map((k,i)=>esc(data.catalog[k].name)+': '+esc(rs[i]?.status||'Não instalado')).join(' · ')+'</div>':'')+'<div class="actions">'+controls+'</div></article>'}
function serviceRows(){let rs=Object.entries(data.records).filter(([,r])=>!r.tunnel_only||r.scope==='proxy-tor');return tunnelSummary()+(rs.length?list(rs.map(([i,r])=>row('<b>'+esc(data.catalog[r.key].name)+'</b> '+pill(r.status,r.running)+'<div class="caption">'+esc(r.scope==='individual'?'Individual':data.stacks[r.scope]?.name)+(profiles[r.scope]?' · Túnel':'')+' · '+esc(r.mode)+(r.autostart?' · no login':'')+'</div>'+(transport(r.scope,r.key)?'':portHtml(r))+statsHtml(r),actionButtons(r.scope,r.key,r)+(!available()&&r.status==='Falhou'?btn('Ver logs','logs',r.scope,r.key):''))).join('')):data.routing.tunnel.managed?'':'<div class="notice">Nenhuma instância local em execução.</div>')}
function routeName(c){return (c.scope==='individual'?'Individual':data.stacks[c.scope]?.name)+' · '+data.catalog[c.key]?.name}
function routingPage(){return connectionPage(true)}

function render(){
 if(!data){nav();return}
 let c=data.capabilities,rs=Object.values(data.records),active=rs.filter(x=>x.running).length,auto=rs.filter(x=>x.autostart).length,stacks=Object.values(data.stacks).length;nav();
 $('appVersion').textContent=data.version.replace('-alpha',' Alpha ');
 $('system').textContent=c.system+' · '+c.arch;$('runtime').innerHTML=pill(c.rootless?'Rootless':'Podman indisponível',c.rootless);
 let warning=!c.rootless||c.cgroups!=='v2'?'<div class="notice warn">'+esc(c.error||'Requer Podman rootless e cgroups v2.')+' <a href="#environment" data-nav="environment">Ver checklist</a></div>':'';
 let h=(data.read_only?'<div class="notice warn">Modo somente leitura.</div>':'')+(data.demo?'<div class="notice warn">Prévia navegável · todas as operações são simuladas.</div>':'');
 const live=data.routing;
 if(live.tunnel.managed)selectedProfile=profiles[live.tunnel.scope]?live.tunnel.scope:'proxy-arti';
 else if(view==='connection'&&!selectedProfile&&data.stacks.guardvpn.apps.some(k=>data.records[ids('guardvpn',k)]?.running))selectedProfile='guardvpn';
 if(!profiles[selectedProfile])selectedProfile=Object.keys(profiles).find(s=>live.tunnel.scopes?.includes(s))||Object.keys(profiles).find(s=>data.stacks[s].apps.some(k=>data.records[ids(s,k)]))||'proxy-arti';


 if(view==='connection'||view==='diagnosis')h+=connectionPage(view==='diagnosis')+warning;
 else if(view==='filterdns')h+=filterPage()+warning;
 else if(view==='overview'){
 h+=heading('Visão geral','Gerenciamento OCI no escopo do usuário',btn('Abrir catálogo','nav','apps','','','primary'))+warning+
 '<div class="grid four">'+[['Instâncias',rs.length],['Em execução',active],['No login',auto],['Stacks disponíveis',stacks]].map(([a,b])=>'<div class="card"><div class="caption">'+a+'</div><div class="metric">'+b+'</div></div>').join('')+'</div>'+
 '<div class="section">Roteamento transparente</div>'+list(row(esc(live.tunnel.active?'Túnel ativo':'Desconectado'),link('GuardVPN','connection')))+
 activity()+
 '<div class="section">Stacks</div><div class="grid two">'+Object.entries(data.stacks).slice(0,4).map(([s,x])=>stackCard(s,x)).join('')+'</div><div class="section">Serviços instalados</div>'+serviceRows();
 }else if(view==='dnsapps'){
 const entries=Object.entries(data.catalog).filter(([k,c])=>c.kind==='DNS');
 h+='<div class="gv"><div class="spread"><h1>Aplicativos DNS</h1></div>'+warning+dnsChooser()+'<div class="grid two">'+entries.map(([k,c])=>cardApp(k,c,true)).join('')+'</div>';
 const shared=rs.filter(r=>r.scope!=='individual'&&!transport(r.scope,r.key)&&data.catalog[r.key]?.kind==='DNS');
 if(shared.length)h+='<div class="section">Instâncias em stacks</div>'+list(shared.map(r=>row(esc(routeName(r)),pill(r.status,r.running)+btn('Abrir stacks','nav','stacks'))).join(''));
 h+='</div>';
 }else if(view==='apps'){
 const psiCard='psiphon'.includes(query.toLowerCase())?stackCard('guardvpn',data.stacks.guardvpn):'';
 let apps=Object.entries(data.catalog).filter(([k,x])=>x.kind==='DNS'&&(!query||x.name.toLowerCase().includes(query.toLowerCase())));
 h+=heading('Aplicativos DNS','Instalação individual com rede própria · a suíte Psiphon aparece no início')+warning+'<div class="actions" style="margin-bottom:14px"><input id="search" placeholder="Buscar aplicação" value="'+esc(query)+'" aria-label="Buscar aplicação"></div><div class="grid">'+psiCard+apps.map(([k,x])=>cardApp(k,x)).join('')+'</div>';
 }else if(view==='stacks')h+=heading('Stacks e suítes','Redes isoladas, dependências e serviços próprios')+warning+'<div class="grid two">'+Object.entries(data.stacks).map(([s,x])=>stackCard(s,x)).join('')+'</div>';
 else if(view==='services')h+=heading('Serviços','Processos Podman, portas e inicialização')+warning+serviceRows();
 else if(view==='routing'){h+=routingPage()}
 else if(view==='maintenance'){
 const rows=(data.leftovers||[]).map(r=>row('<b>'+esc(routeName(r))+'</b><div class="caption">'+esc(r.resources.join(' · '))+'</div>',available()?btn('Limpar resíduos','clean',r.scope,r.key):'')).join('');
 h+=heading('Manutenção','Resíduos de instalações removidas deste inventário',btn('Atualizar','route-refresh'))+warning+

 (rows?list(rows):'<p class="muted">Nenhum resíduo identificado neste inventário.</p>');
 }
 else if(view==='legacy'){
 h+=heading('Inventário nativo','Identificação de instalações antigas, sem modificações',btn('Consultar sistema','legacy','','','','primary'));
 h+=legacy===null?'<div class="notice">Consulte as unidades do sistema e binários existentes. Nenhum pacote será modificado.</div>':legacy.length?list(legacy.map(x=>row('<b>'+esc(x.key)+'</b><div class="caption">'+esc(x.unit)+'</div><div class="path">'+esc(x.paths.join(' · '))+'</div>',pill('Somente leitura',false))).join('')):'<div class="notice">Nenhum componente do catálogo legado identificado.</div>';
 }else if(view==='host'){
 h+=heading('Integração com o sistema','GuardVPN e DNS')+'<section><p>O túnel TCP usa o NetworkManager e contêineres temporários. O DNS Guard pode ser usado separadamente.</p>'+link('GuardVPN','connection')+'</section>';
 }else if(view==='environment'){
 let checks=[['Distribuição',c.system,true],['Imagem imutável',c.image?'Detectada':'Não detectada',true],['Arquitetura',c.arch,true],['Podman',c.podman||'Ausente',!!c.podman],['Rootless',c.rootless?'Confirmado':'Não confirmado',c.rootless],['Cgroups',c.cgroups||'Indisponível',c.cgroups==='v2'],['systemd de usuário',c.systemd?'Disponível':'Indisponível',c.systemd],['Quadlet',c.quadlet?'Disponível':'Indisponível',c.quadlet],['Linger',c.linger===true?'Ativo':c.linger===false?'Desativado':'Desconhecido',c.linger===true],['Homebrew',c.brew?'Disponível':'Ausente',c.brew]];
 if(c.mac)checks=checks.filter(([k])=>!['Imagem imutável','systemd de usuário','Quadlet','Linger'].includes(k));
 h+=heading('Ambiente e compatibilidade','Verificações para o backend OCI')+warning+(c.stats_error?'<p>'+esc(c.stats_error)+'</p>':'')+list(checks.map(([k,v,g])=>row('<b>'+esc(k)+'</b>',pill(v,g))).join(''))+'<div class="section">Dependências e armazenamento</div><div class="card"><p>'+esc(c.hint)+'</p><div class="path">'+esc(data.root)+'</div><small>'+(data.packaged?'Python e dependências web empacotados. Pré-requisitos do host: consulte o README.':'Preparação pelo terminal · bash '+esc(data.script||'priv_manager.py')+' --install')+'</small></div>';
 }else if(view==='history')h+=heading('Histórico','Operações locais do gerenciador')+(data.events.length?list(data.events.map(x=>row('<b>'+esc(x.message)+'</b><div class="caption">'+esc(x.time)+'</div>','')).join('')):'<div class="notice">Nenhuma operação registrada.</div>');
 $('view').innerHTML=h;
 if($('strategy'))$('strategy').onchange=e=>{$('randomPool').hidden=e.target.value==='strict';$('strictPool').hidden=!$('randomPool').hidden};
 if($('windowDNS')){$('windowDNS').onchange=e=>{period=Number(e.target.value);sampleDNS()};sampleDNS()}
 if($('profileMenu'))$('profileMenu').disabled=!!(live.tunnel.managed||live.session.managed||live.dns.managed);if($('profileMenu'))$('profileMenu').onchange=e=>{selectedProfile=e.target.value;render()};
 if($('resolver'))$('resolver').onchange=e=>{systemDNS=e.target.value;render()};
 let search=$('search');if(search){search.addEventListener('change',()=>{query=search.value;render()})}
}
function goto(p){if(![...catalogPages,...topPages].some(x=>x[0]===p))return;$('tools').open=false;view=p;render();scrollTo(0,0)}
function modal(title,body,foot=''){let m=$('modal');m.innerHTML='<header><h2>'+esc(title)+'</h2><button data-action="close" aria-label="Fechar">×</button></header>'+body+'<footer>'+foot+'</footer>';if(!m.open)m.showModal()}
function manage(s,k){
 let r=data.records[ids(s,k)],a=data.catalog[k];if(!r)return;
 let opts=btn('Logs','logs',s,k)+btn('Testar','test',s,k);
 if(r.needs_repair)opts+=btn('Reparar','repair',s,k,'','primary');
 if(data.routing?.candidates.some(c=>c.iid===ids(s,k)))opts+=btn('Roteamento','route-nav');
 if(a.config)opts+=btn('Configuração','edit',s,k);
 for(const op of ['backup','update','remove'])opts+=btn(labels[op],op,s,k,'',op==='remove'?'danger':'');
 if(r.backups.length)opts+=btn('Restaurar backup','restore-select',s,k);
 let links=data.demo?"":r.ports.filter(p=>['Painel','API'].includes(p.label)).map(p=>'<a href="http://127.0.0.1:'+Number(p.host)+'/" target="_blank" rel="noopener noreferrer">'+esc(p.label)+' local ↗</a>').join(' · ');
 modal(a.name+' · '+s,'<p>'+esc(r.status)+' · '+esc(r.mode)+'</p>'+portHtml(r)+'<p>'+links+'</p><div class="path">'+esc(r.source.ref)+'</div><div class="path">Imagem local · '+esc(r.image_id)+'</div><p class="caption">'+esc(r.source.signature||'Build local')+'</p><p class="muted">Para atualizar, configurar, desinstalar ou fazer backup, pare o serviço. A desinstalação padrão preserva os dados.</p><div class="actions">'+opts+'</div>');
}
function fields(s,k,op){
 let keys=k?[k]:data.stacks[s]?.apps||[];
 let body='<p>Consulte uma tag no registro. A confirmação exibirá o digest resolvido para sua arquitetura. Sem troca automática de tag durante o download.</p>';
 if(op==='install'&&!profiles[s])body+='<label>Backend de serviços</label><select class="full" id="mode"><option value="auto">Automático</option><option value="manual">Podman manual (sem autostart)</option>'+ (data.capabilities.quadlet?'<option value="quadlet">Quadlet</option>':'')+'</select>';
 if(keys.length===1)body+='<label>Tag de imagem/base (opcional)</label><input class="full" id="tag" placeholder="'+esc(data.catalog[keys[0]].tag)+'">';
 if(keys.length>1)body+='<p class="caption">Tags opcionais por componente. Uma tag explícita dispensa a consulta de versão ao GitHub.</p>'+keys.filter(key=>op!=='install'||!data.records[ids(s,key)]).map(key=>'<label>'+esc(data.catalog[key].name)+' · '+(data.catalog[key].base?'imagem base':'imagem')+'</label><input class="full" id="tag-'+esc(key)+'" maxlength="128" placeholder="'+esc(data.catalog[key].tag)+'">').join('');


 modal(labels[op],body,btn('Cancelar','close')+btn('Continuar','plan-fields',s,k,op,'primary'))
}
const immediate={'dns-stop':'Desativando DNS Guard…','tun-stop':'Desconectando…','tun-test':'Testando conexão…'};
function progress(message=''){
 const node=$('working');node.textContent=message;node.hidden=!message;
 if(message){$('toast').hidden=true;if($('modal').open)$('modal').close()}
}
function installProgress(stage,scope){
 const name=profiles[scope]?.[0]||'perfil';
 modal('Instalando '+name,'<div role="status" aria-live="polite"><div class="progress"><span></span></div><p>'+esc(stage)+'</p><small>Se houver downloads, isso pode levar alguns minutos. Seus dados e backups são preservados.</small></div>');
 const close=$('modal').querySelector('header button');if(close)close.hidden=true;
}
async function direct(op,s,k,options){
 if(busy)return;
 clearOperationError();
 busy=true;
 const message=immediate[op]||(op==='tun-start'?'Conectando e verificando DNS e saída…':op==='install'?'Instalando perfil…':op==='start'?'Iniciando serviço…':'Parando serviço…');
 if(op==='install'&&!k&&profiles[s])installProgress('Verificando componentes e imagens…',s);
 else progress(message);
 try{
   
  const plan=await request('/api/plan',{action:op,scope:s,key:k||null,options});
  if(!plan.ticket||plan.action!==op)throw Error('A operação mudou. Tente novamente.');
  if(op==='install'&&!k&&profiles[s])installProgress('Preparando imagens, Blocky e filtro DNS…',s);
  await request('/api/apply',{ticket:plan.ticket});
  await poll(op)
 }catch(e){busy=false;progress();await refresh(false);operationError(e.message)}
}
let cleanSequence=0,cleanTicket=null;
async function prepare(op,s,k,options={}){
  if(op==='tun-start')return direct(op,s,k,options);
  if(op==='install'&&profiles[s]&&!k){selectedProfile=s;return direct(op,s,k,{...options,expanded:true})}
 if(Object.hasOwn(immediate,op)||(!k&&profiles[s]&&op==='stop'&&!data.routing.session.managed))return direct(op,s,k,options);
 if(busy)return;busy=true;modal('Verificando '+labels[op],'<div class="progress"><span></span></div><p class="muted">Consultando ambiente, repositórios e inventário.</p>');
 try{
 let plan=await request('/api/plan',{action:op,scope:s,key:k||null,options});
 let images=Object.entries(plan.images||{}).map(([id,x])=>row('<b>'+esc(id)+'</b><div class="path">'+esc(x.ref)+'</div><div class="caption">'+esc(x.architecture)+' · '+esc(x.tag)+' · '+esc(x.origin||'Registro OCI')+'</div><div class="caption">'+esc(x.signature)+'</div>','')).join('');
 let ps=Object.entries(plan.ports||{}).map(([id,p])=>row(esc(id),portHtml({ports:p}))).join('');
 modal('Confirmar '+labels[op],'<p>'+esc(plan.notice)+'</p><p class="caption">Componentes · '+esc(plan.items.join(', ')||'preferências GNOME')+' · '+esc(plan.mode)+'</p>'+(images?'<h3>Imagens resolvidas</h3>'+list(images):'')+(ps?'<h3 style="margin-top:14px">Portas locais</h3>'+list(ps):''),btn('Cancelar','close')+btn('Confirmar','apply','','',plan.ticket,'primary'));
 }catch(e){modal('Operação indisponível','<div class="notice warn">'+esc(e.message)+'</div>',btn('Fechar','close')+(['install','update'].includes(op)?btn('Opções avançadas','advanced-tags',s,k,op):''))}
 finally{busy=false}
}
async function apply(ticket,op=''){
 if(busy)return;clearOperationError();busy=true;modal('Executando','<div class="progress"><span></span></div><p>Operação em andamento. Downloads e builds podem levar alguns minutos.</p><small>O painel não executa sudo. DNS Guard e TUN usam autorização existente do NetworkManager.</small>');
 try{await request('/api/apply',{ticket});await poll(op)}
 catch(e){busy=false;modal('Operação não iniciada','<p>'+esc(e.message)+'</p>',btn('Fechar','close'))}
}
async function poll(op=""){
 clearTimeout(jobTimer);
 try{let j=await request('/api/job');if(j.state==='running'){jobTimer=setTimeout(()=>poll(op),900);return}
 progress();busy=false;await refresh(false);
 if(j.state==='finished'&&j.result?.ok&&op){
  const r=j.result;
  if($('modal').open)$('modal').close();

   if(op==='dns-stop'||op==='tun-stop'||op==='tun-start'||op==='start'||op==='stop')return;
   if(op==='install'){
    notify('Instalação concluída.');
    return
   }
  if(op==='remove'||op==='clean'){
   const kept=(r.details||[]).filter(x=>/preservad|recusa|em uso|falh/i.test(x));
   if(kept.length)modal('Itens mantidos','<p>'+kept.map(esc).join('<br>')+'</p>',btn('Fechar','close'));
   else notify(op==='remove'?'Desinstalação concluída.':'Limpeza concluída.');
   return
  }
  if(op==='tun-test'){
   modal('Resultado do teste','<p>'+esc(r.message)+'</p>'+(r.details||[]).map(d=>'<p>'+esc(d)+'</p>').join(''),btn('Fechar','close'));return
  }
 }
 if(j.state==='finished'){let r=j.result;if(!r.ok){operationError([r.message,...(r.details||[])].join('\n'));return}modal('Operação concluída','<div class="notice">'+esc(String(r.message).split('\n')[0])+'</div>'+(String(r.message).includes('\n')?'<pre>'+esc(String(r.message).split('\n').slice(1).join('\n'))+'</pre>':'')+((r.details||[]).length?'<pre>'+esc(r.details.join('\n'))+'</pre>':'')+((r.completed||[]).length?'<p>Concluídos: '+esc(r.completed.join(', '))+'</p>':''),btn('Fechar','close'))}
 }catch(e){progress();busy=false;modal('Estado indisponível','<p>'+esc(e.message)+'</p>',btn('Fechar','close'))}
}
async function refresh(user=true){
 if(busy)return;
 try{data=await request('/api/state');render();if(user)notify('Inventário atualizado.')}
 catch(e){if(!data)$('view').innerHTML='<div class="notice warn">'+esc(e.message)+'</div>';else notify(e.message)}
}
function fxDialog(message='',link=''){
 const fx=data.routing?.tunnel?.fx||{};
 if(!fx.installed){modal('Firefox VPN · conta','<div class="notice warn">Instale o perfil GuardVPN · Firefox VPN primeiro.</div>',btn('Fechar','close'));return}
 const n=fx.running?Number(fx.accounts||0):null;
 const status=!fx.running?'Conta ainda não verificada':(n>0?(n===1?'1 conta pronta':n+' contas prontas'):'Nenhuma conta ainda');
 let body=(message?'<div class="notice">'+esc(message)+'</div>':'')+'<p><b>'+esc(status)+'</b>'+(fx.error?' <span class="muted">'+esc(fx.error)+'</span>':'')+'</p>';
 body+='<p class="muted">Entre pelo painel do Firefox VPN ou importe o backup (.zip) salvo no app do celular/PC. No app: Accounts → Sign in with the browser → Add account → ⋮ → Save a backup.</p>';
 if(link)body+='<p><a href="'+esc(link)+'" target="_blank" rel="noopener noreferrer">Abrir painel do Firefox VPN ↗</a> <span class="caption">(link de uso único; se a aba não abriu, clique aqui)</span></p>';
 body+='<details><summary>Mais opções</summary><p class="caption">Túnel transparente: sem proxy local e sem expor o SOCKS5 interno (10810) no host. Só TCP nas portas 80, 443, 8080 e 8443. O backup contém o login da conta: guarde-o em local privado.</p><div class="actions">'+btn('Exportar backup','fx-export')+(fx.running?btn('Parar gerenciamento','fx-stop'):'')+'</div></details>';
 let acts='';
 if(!data.routing.tunnel.managed){
  acts+='<button class="primary" data-action="fx-open">Abrir painel ↗</button>';
  acts+='<input type="file" id="fxFile" accept=".zip,application/zip" aria-label="Backup do Firefox VPN (.zip)"><button data-action="fx-import">Importar backup</button>';
 }
 modal('Firefox VPN · conta',body,'<div id="fxMsg" class="muted"></div><div class="actions">'+acts+btn('Fechar','close')+'</div>');
}
async function fxRequest(kind,extra){
 if(busy)return null;
 busy=true;progress(kind==='panel'?'Abrindo o painel do Firefox VPN…':kind==='import'?'Importando backup…':kind==='export'?'Preparando backup…':'Parando…');
 try{const r=await request('/api/fx/'+kind,extra||{});progress();busy=false;await refresh(false);return r}
 catch(e){progress();busy=false;await refresh(false);fxDialog(e.message);return null}
}
async function fxOpen(){
 if(busy)return;
 const w=window.open('about:blank','_blank');
 const r=await fxRequest('panel');
 if(!r){try{w&&w.close()}catch(_){};return}
 if(w&&!w.closed){try{w.opener=null;w.location=r.url}catch(_){} fxDialog('Painel aberto em outra aba. Faça login; depois importe o backup ou feche a aba e conecte.')}
 else fxDialog('',r.url);
}
async function fxImportFile(f){
 if(busy||!f)return;
 if(f.size>3_000_000){fxDialog('Arquivo demasiado grande (máximo 3 MB).');return}
 let data;
 try{data=await new Promise((res,rej)=>{const rd=new FileReader();rd.onload=()=>res(String(rd.result||'').split(',').pop());rd.onerror=()=>rej(Error('Falha ao ler o arquivo.'));rd.readAsDataURL(f)})}catch(e){fxDialog(e.message);return}
 const r=await fxRequest('import',{data});
 if(r)fxDialog(r.message||'Backup importado.');
}
async function fxExport(){
 const r=await fxRequest('export');
 if(!r)return;
 const bin=Uint8Array.from(atob(r.data),c=>c.charCodeAt(0));const u=URL.createObjectURL(new Blob([bin],{type:'application/zip'}));
 const el=document.createElement('a');el.href=u;el.download=r.name;document.body.appendChild(el);el.click();el.remove();setTimeout(()=>URL.revokeObjectURL(u),5000);
 fxDialog('Backup salvo: '+r.name);
}
async function fxStop(){const r=await fxRequest('stop');if(r)fxDialog(r.message||'Gerenciamento parado.')}
async function handle(b){
 let a=b.dataset.action,s=b.dataset.scope,k=b.dataset.key,x=b.dataset.extra;
 if(a==='fx-account'){if(!data.routing.tunnel.managed)fxDialog();return}
 if(a==='fx-open'){fxOpen();return}
 if(a==='fx-import'){const f=$('fxFile')?.files?.[0];if(!f){const i=$('fxFile');if(i){i.value='';i.click()}return}fxImportFile(f);return}
 if(a==='fx-export'){fxExport();return}
 if(a==='fx-stop'){fxStop();return}
 if(a==='close'){if(!busy)$('modal').close();return}
 if(busy)return;
 if(a==='bridge-open'){
    modal('Arti com Lyrebird','<p>Informe pontes obfs4 válidas. Elas serão salvas em arquivo privado e reutilizadas nas próximas conexões. <a href="https://bridges.torproject.org/bridges?transport=obfs4" target="_blank" rel="noopener noreferrer">Obter pontes do Projeto Tor</a></p><label for="obfsLines">Uma linha completa por ponte (até cinco)</label><textarea id="obfsLines" autocomplete="off" autocorrect="off" spellcheck="false" maxlength="4096" placeholder="obfs4 …"></textarea><p class="caption">Se a ponte falhar, o painel não tentará o Arti direto; a rede anterior será restaurada.</p>',btn('Cancelar','close')+btn('Salvar e conectar','bridge-apply',s,'','','primary'));return
 }
  if(a==='bridge-apply'){
    const bridges=$('obfsLines').value.trim();if(!bridges){$('obfsLines').focus();return}
    $('obfsLines').value='';
    return prepare('tun-start','proxy-arti','',{transport:'obfs4',bridges});
  }
  if(a==='tun-start'&&s==='proxy-arti'&&k==='obfs4')return prepare('tun-start',s,'',{transport:'obfs4'});

 if(a==='choose-dns'){systemDNS=k;render();return}
 if((a==='choose'||a==='open-guard')&&filterProfiles[s]){
   if(!data.routing.tunnel.managed)selectedProfile=s;
   goto('connection');return
 }

 if(a==='remove'||a==='clean'){
 const removing=a==='remove';
 let target=k?routeName({scope:s,key:k}):data.stacks[s].name;
 if(removing&&(k?[k]:data.stacks[s].apps).some(key=>data.records[ids(s,key)]?.running)){
  modal(target+' em execução','<p>Para desinstalar, pare '+(k?'o aplicativo':'a suíte')+' primeiro.</p>',btn('Cancelar','close')+btn(k?'Parar aplicativo':'Parar suíte','stop',s,k,'','primary'));return
 }
 modal(labels[a]+' · '+target,
 '<label for="cleanMode">O que deseja remover?</label><select class="full" id="cleanMode">'+(removing?'<option value="standard">Somente serviços e contêineres</option>':'')+'<option value="full">Tudo, exceto backups</option><option value="custom">Personalizada</option></select>'+
 '<div id="customClean">'+[['data','Dados e configurações'],['network','Redes exclusivas'],['images','Imagens exclusivas'],['backups','Backups locais']].map(([id,name])=>'<p><label><input type="checkbox" id="clean-'+id+'"> '+name+'</label></p>').join('')+'</div>'+
 '<p id="cleanSummary" aria-live="polite"></p>',
 btn('Cancelar','close')+btn(removing?'Desinstalar':'Apagar resíduos','clean-execute',s,k,a,'danger').replace('<button ','<button id="cleanSubmit" '));
 const mode=$('cleanMode');
 const update=async()=>{
  const serial=++cleanSequence;cleanTicket=null;
  const custom=mode.value==='custom',standard=mode.value==='standard';
  $('customClean').hidden=!custom;
  const backups=custom&&$('clean-backups').checked;
  const empty=custom&&!['data','network','images','backups'].some(id=>$('clean-'+id).checked);
  $('cleanSubmit').disabled=empty;
  $('cleanSubmit').textContent=backups?(removing?'Desinstalar e apagar backups':'Apagar incluindo backups'):removing?(standard?'Desinstalar':'Desinstalar e limpar'):'Apagar resíduos';
  const summary=$('cleanSummary'),submit=$('cleanSubmit');
  submit.disabled=true;
  if(empty){summary.textContent='Selecione pelo menos um item.';return}
  const cleanup=mode.value==='full'?['data','network','images']:standard?[]:['data','network','images','backups'].filter(id=>$('clean-'+id).checked);
  summary.textContent='Conferindo o que será removido…';
  try{
    const consent={action:a,scope:s,key:k||null,cleanup};
    const plan=await request('/api/plan',{action:a,scope:s,key:k||null,options:{cleanup,consent}});
    if(serial!==cleanSequence||summary!==$('cleanSummary'))return;
    if(!plan.ticket||plan.action!==a)throw Error('Plano de remoção inválido.');
    summary.textContent=(standard?'Mantém dados, configurações, backups, redes e imagens. ':'')+plan.notice;
    cleanTicket={ticket:plan.ticket,action:a,scope:s,key:k||''};submit.disabled=false
  }catch(e){if(serial===cleanSequence)summary.textContent=e.message}
 };
 mode.onchange=update;$('customClean').onchange=update;return update()
 }
 if(a==='clean-execute'){
 const plan=cleanTicket;
 if(!plan||plan.action!==x||plan.scope!==s||plan.key!==(k||''))return;
 cleanTicket=null;++cleanSequence;return apply(plan.ticket,x)
 }
 if(a==='route-nav'){ $('modal').close();goto('routing');return }
 if(a==='route-refresh'){await refresh();return}
 if(a==='nav'){goto(s);return}if(a==='manage'){manage(s,k);return}
 if(a==='stack-manage'){
 let app=data.stacks[s];
 if(profiles[s]){
   const members=app.apps.map(z=>data.records[ids(s,z)]).filter(Boolean);
   modal(app.name,list(members.map(r=>row(esc(data.catalog[r.key].name),esc(r.status))).join(''))+'<div class="actions">'+(members.some(r=>r.running)?btn('Parar serviços antigos','stop',s):'')+members.filter(r=>r.autostart).map(r=>btn('Desativar login · '+data.catalog[r.key].name,'disable',s,r.key)).join('')+btn('Backup','backup',s)+btn('Atualizar','update',s)+btn('Desinstalar','remove',s,'','','danger')+'</div>');return
 }
 modal(app.name,list(app.apps.map(k=>{let r=data.records[ids(s,k)];return row('<b>'+esc(data.catalog[k].name)+'</b>',actionButtons(s,k,r))}).join(''))+'<div class="actions">'+btn('Ativar login','enable',s)+btn('Desativar login','disable',s)+btn('Backup','backup',s)+btn('Atualizar','update',s)+btn('Desinstalar','remove',s,'','','danger')+'</div>');return
 }
 if(a==='legacy'){try{legacy=await request('/api/legacy');render()}catch(e){notify(e.message)}return}

 if(a==='install'&&!k&&profiles[s])return prepare(a,s,k);

 if(a==='install'||a==='update'){fields(s,k,a);return}
 if(a==='advanced-tags'){fields(s,k,x);return}
 if(a==='upgrade-guard'&&profiles[s]){
  const c=data.policies[s];if(!c||c.advanced)return;
  return prepare('policy',s,'',{primary:c.primary,secondary:c.secondary,strategy:c.strategy,providers:c.providers,ttl:c.ttl,limit:c.limit,prefetch:c.prefetch,list:c.list,deny:c.deny,allow:c.allow,stamp:c.stamp,reuse_hosts:['hosts','hagezi'].includes(c.list)&&!!c.size})
 }
 if(a==='dns-defaults'&&profiles[s]){
  const c=data.policies[s];
  if(!c||c.advanced||!available())return;
  return prepare('policy',s,'',{primary:'cloudflare',secondary:'quad9',strategy:'parallel_best',providers:['cloudflare','quad9','adguard','controld'],ttl:120,limit:250000,prefetch:true,list:'hagezi',deny:c.deny,allow:c.allow,stamp:c.stamp,reuse_hosts:c.list==='hagezi'&&!!c.size})
 }
 if(a==='save-filter'){
  const opts={primary:$('up1').value,secondary:$('up2').value,list:$('adSource').value,allow:$('allowDomains').value,deny:$('denyDomains').value,replace:!!$('policyReplace')?.checked,stamp:data.policies[s].stamp};
  opts.prefetch=!!$('prefetch')?.checked;opts.strategy=$('strategy').value||'strict';opts.ttl=Number($('ttl').value||60);opts.limit=Number($('limit').value||10000);
  if(opts.strategy!=='strict'){
    opts.providers=dnsCatalog.map(x=>x[0]).filter(k=>$('pool-'+k).checked);
    if(opts.providers.length<2)return notify('Selecione dois ou mais servidores DNS.');
    [opts.primary,opts.secondary]=opts.providers;
  }
  if(opts.primary===opts.secondary){notify('Escolha um DNS reserva diferente do principal.');return}
  if(data.policies[s].advanced&&!opts.replace){notify('Confirme a substituição após backup.');return}
  opts.reuse_hosts=!$('refreshLists')?.checked&&['hosts','hagezi'].includes(opts.list)&&opts.list===data.policies[s].list&&!!data.policies[s].size;
  return prepare('policy',s,'',opts)
 }
 if(a==='plan-fields'){
 let o={};if(!k&&data.stacks[s]){o.tags={};for(let key of data.stacks[s].apps){let v=$('tag-'+key)?.value.trim();if(v)o.tags[key]=v}}for(let f of ['tag','mode'])if($(f)?.value.trim())o[f]=$(f).value.trim();prepare(x,s,k,o);return}
 if(a==='logs'||a==='edit'){
  try{let r=await request('/api/'+(a==='logs'?'logs':'config')+'/'+encodeURIComponent(ids(s,k)));
  if(a==='logs')modal('Logs · '+data.catalog[k].name,'<p class="caption">Registros pessoais. Podem conter tokens de configuração. Evite compartilhar.</p><pre>'+esc(r.text)+'</pre>',btn('Fechar','close')+btn('Atualizar','logs',s,k));
  else modal('Configuração · '+data.catalog[k].name,'<p class="caption">Pare o serviço antes de salvar. A configuração atual será copiada.</p>'+(profiles[s]&&k==='blocky'?'<p>O túnel aplica blockType zeroIP. Perfis antigos com nxDomain são convertidos na sessão. Use zeroIP ao salvar.</p>':'')+'<textarea id="configText">'+esc(r.text)+'</textarea>',btn('Cancelar','close')+btn('Validar e salvar','config-save',s,k,'','primary'));
  }catch(e){notify(e.message)}return
 }
 if(a==='config-save'){prepare('config',s,k,{config:$('configText').value});return}
 if(a==='purge-dialog'){
 modal('Apagar dados de '+data.catalog[k].name+'?','<p>Exclui permanentemente os dados e configurações desta instalação. Os backups ficam salvos.</p>',btn('Cancelar','close')+btn('Apagar dados','erase-data',s,k,'','danger'));return
 }
 if(a==='erase-data')return prepare('clean',s,k,{cleanup:['data'],consent:{action:'clean',scope:s,key:k,cleanup:['data']}})
 if(a==='restore-select'){let r=data.records[ids(s,k)];modal('Restaurar backup','<label>Selecione uma revisão</label><select class="full" id="backupSelect">'+r.backups.map(v=>'<option>'+esc(v)+'</option>').join('')+'</select>',btn('Cancelar','close')+btn('Continuar','restore-plan',s,k,'','primary'));return}
 if(a==='restore-plan'){prepare('rollback',s,k,{backup:$('backupSelect').value});return}
 if(a==='apply'){apply(x);return}
 if(labels[a])return prepare(a,s,k);
}
document.addEventListener('click',e=>{let n=e.target.closest('[data-nav]');if(n){e.preventDefault();goto(n.dataset.nav);return}let a=e.target.closest('[data-action]');if(a){e.preventDefault();handle(a)}});
document.addEventListener('change',e=>{if(e.target&&e.target.id==='fxFile'&&e.target.files&&e.target.files[0])fxImportFile(e.target.files[0])});
$('refresh').onclick=()=>refresh();document.addEventListener('click',e=>{if(!e.target.closest('#tools'))$('tools').open=false});document.addEventListener('keydown',e=>{if(e.key==='Escape')$('tools').open=false});
const themePref=()=>{try{return localStorage.getItem('pm-theme')}catch(_){return 'unavailable'}};
const applyTheme=light=>{document.body.classList.toggle('light',light);$('theme').setAttribute('aria-pressed',String(light))};
applyTheme(themePref()==='light'||(themePref()===null&&matchMedia('(prefers-color-scheme: light)').matches));
$('theme').onclick=()=>{const light=!document.body.classList.contains('light');applyTheme(light);try{localStorage.setItem('pm-theme',light?'light':'dark')}catch(_){}};
$('modal').addEventListener('close',()=>{const x=$('obfsLines');if(x)x.value=''});
$('modal').addEventListener('cancel',e=>{if(busy)e.preventDefault()});
if(typeof setInterval==='function')setInterval(()=>{if(!document.hidden)sampleDNS()},20000);
if(typeof document.addEventListener==='function')document.addEventListener('visibilitychange',()=>{if(!document.hidden)sampleDNS()});
async function init(){
 token=location.hash.slice(1);if(/^[A-Za-z0-9_-]{43}$/.test(token)){sessionStorage.setItem('pm7',token);history.replaceState(null,'',location.pathname)}else token=sessionStorage.getItem('pm7')||'';
 
 if(!token){$('view').innerHTML='<div class="notice">Abra o endereço de acesso gerado no terminal do Priv Manager.</div>';return}
 await refresh(false);if(data)try{let j=await request('/api/job');if(j.state==='running'){busy=true;modal('Operação em andamento','<div class="progress"><span></span></div>');poll()}}catch(e){notify(e.message)}
}
init();
</script></body></html>"""

def ensure_runtime(wheelhouse=None):
    if packaged():
        # Bundled packages are verified locally; never bootstrap pip/venv from
        # inside a PyInstaller executable.
        import fastapi, uvicorn, yaml
        return Path(sys.executable)
    import venv
    root=private_dir(Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local/share"))/"priv-manager"/"alpha7-runtime")
    probe="import fastapi,uvicorn,yaml"
    def ready(py):
        return Path(py).is_file() and run([py,"-I","-c",probe],20,False).returncode==0
    if sys.prefix!=sys.base_prefix and ready(sys.executable):
        print("[OK] Ambiente virtual · FastAPI · Uvicorn · PyYAML");return Path(sys.executable)
    marker=root/"current"
    fd=os.open(root/"runtime.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        if marker.exists():
            name=regular(marker,100).decode().strip()
            if re.fullmatch(r"env-[a-z0-9_]+",name):
                py=root/name/"bin/python"
                if ready(py):
                    print("[OK] Ambiente virtual · FastAPI · Uvicorn · PyYAML");return py
        folder=Path(tempfile.mkdtemp(prefix="env-",dir=root));py=folder/"bin/python"
        print("[…] Preparando ambiente virtual pessoal",flush=True)
        try:
            try:venv.EnvBuilder(with_pip=True).create(folder)
            except Exception:
                if not tool("uv"):fail("Python sem ensurepip/venv. Use o Python do Homebrew; nenhuma alteração administrativa foi feita.")
                run([tool("uv"),"venv","--python",sys.executable,folder],120)
            source=["--no-index","--find-links",str(wheelhouse)] if wheelhouse else ["--index-url","https://pypi.org/simple"]
            if run([py,"-I","-m","pip","--version"],15,False).returncode==0:
                run([py,"-I","-m","pip","install","--only-binary=:all:",*source,*REQUIREMENTS],600)
            elif tool("uv"):run([tool("uv"),"pip","install","--python",py,"--only-binary",":all:",*source,*REQUIREMENTS],600)
            else:fail("pip indisponível no ambiente virtual.")
            if not ready(py):fail("Dependências web não passaram na validação.")
            atomic(marker,folder.name);print("[OK] FastAPI\n[OK] Uvicorn\n[OK] PyYAML")
            return py
        finally:
            if not marker.exists() or regular(marker,100).decode().strip()!=folder.name:shutil.rmtree(folder,ignore_errors=True)
    finally:os.close(fd)
def portal_open(path):
    # Pass the local launcher as an fd. Never pass a session token in argv.
    gdbus=tool("gdbus")
    if not gdbus or not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):return False
    try:
        with path.open("rb") as f:
            fd=f.fileno()
            result=subprocess.run([gdbus,"call","--session","--dest","org.freedesktop.portal.Desktop",
                    "--object-path","/org/freedesktop/portal/desktop","--method",
                    "org.freedesktop.portal.OpenURI.OpenFile","",str(fd),"{}"],
                    pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                    env=clean_env(),timeout=6)
            return result.returncode==0 and b"/org/freedesktop/portal/desktop/request/" in result.stdout
    except (OSError,subprocess.TimeoutExpired):return False

def main():
    global ONLINE_COUNTRY
    p=argparse.ArgumentParser(description="Priv Manager — Podman rootless",allow_abbrev=False)
    p.add_argument("--version", action="version",version="Priv Manager "+VERSION)
    p.add_argument("--compatibility",action="store_true",help="Diagnóstico sem instalação")
    p.add_argument("--catalog",action="store_true",help="Catálogo e stacks")
    p.add_argument("--dns-status",action="store_true",help="Estado e checklist DNS Guard")
    p.add_argument("--restore-dns",action="store_true",help="Restaurar DNS anterior")
    p.add_argument("--dns-guard-worker",help=argparse.SUPPRESS)
    p.add_argument("--tunnel-status",action="store_true",help="Estado do túnel transparente")
    p.add_argument("--restore-tunnel",action="store_true",help="Desconectar o túnel e recuperar a rede anterior")
    p.add_argument("--tunnel-guard",help=argparse.SUPPRESS)
    p.add_argument("--proxy-status",action="store_true",help="Estado das preferências GNOME")
    p.add_argument("--restore-proxy",action="store_true",help="Restaurar preferências GNOME anteriores")
    p.add_argument("--install",action="store_true",help="Preparar Homebrew, Podman e o ambiente web no terminal")
    p.add_argument("--web-runtime",action="store_true",help=argparse.SUPPRESS)
    p.add_argument("--prepare-engine",action="store_true",help=argparse.SUPPRESS)
    p.add_argument("--read-only",action="store_true")
    p.add_argument("--no-browser",action="store_true")
    p.add_argument("--wheelhouse",type=Path)
    p.add_argument("--no-country",action="store_true",help="Usar apenas GeoIP local para o país")
    args=p.parse_args()
    ONLINE_COUNTRY=not args.no_country
    if sum(bool(x) for x in (args.restore_dns,args.restore_tunnel,args.restore_proxy,args.dns_status,args.tunnel_status,args.proxy_status,args.tunnel_guard,args.dns_guard_worker))>1:
        p.error("Use um comando de rede por vez.")
    if args.read_only and (args.restore_dns or args.restore_tunnel or args.restore_proxy):
        p.error("Recuperação altera a rede. Use o comando sem --read-only.")
    refuse_root()
    if args.install or args.prepare_engine:
        if len(sys.argv)!=2:p.error("Use o instalador separadamente.")
        if args.install and packaged():
            fail("O runtime Python já está empacotado. Instale Podman/curl e os "
                 "pré-requisitos do host conforme o README; o AppImage/.app não "
                 "executa o instalador shell embutido.")
        if args.install:os.execve("/bin/bash",["bash",str(Path(__file__).resolve()),"--install"],clean_env())
        prepare_engine();return
    if MAC and any((args.restore_dns,args.restore_tunnel,args.restore_proxy,args.dns_status,args.tunnel_status,args.proxy_status,args.tunnel_guard,args.dns_guard_worker)):
        fail("Integrações de rede do host disponíveis apenas no Linux.")
    if args.dns_status or args.restore_dns or args.dns_guard_worker:
        root=Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local/share"))/"priv-manager"/"oci"
        if not root.exists():print("Nenhum inventário.");return
        manager=NetworkRecovery(root,True) if args.restore_dns else Manager(root)
        if args.dns_guard_worker:manager.dns_guard.watch(args.dns_guard_worker);return
        if args.dns_status:
            print(json.dumps(manager.state()["routing"]["dns"],indent=2,ensure_ascii=False));return
        with manager.exclusive():print(manager.dns_guard.stop())
        return
    if args.tunnel_status or args.restore_tunnel or args.tunnel_guard:
        root=Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local/share"))/"priv-manager"/"oci"
        if not root.exists():print("Nenhum inventário.");return
        manager=NetworkRecovery(root,False) if args.restore_tunnel or args.tunnel_guard else Manager(root)
        if args.tunnel_guard:
            manager.tunnel.watch(args.tunnel_guard);return
        if args.tunnel_status:print(json.dumps(manager.tunnel.report(),indent=2,ensure_ascii=False));return
        with manager.exclusive():print(manager.tunnel.stop())
        return
    if args.proxy_status or args.restore_proxy:
        root=Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local/share"))/"priv-manager"/"oci"
        proxy=SessionProxy(root)
        if args.proxy_status:
            print(json.dumps(proxy.report(),indent=2,ensure_ascii=False));return
        if not root.exists() or not proxy.load():print("Nenhum backup de proxy GNOME.");return
        private_dir(root)
        fd=os.open(root/"operation.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:fail("Outra operação está em curso.")
            stamp,_=proxy.prepare("proxy-local");print(proxy.apply("proxy-local",stamp))
        finally:os.close(fd)
        return
    if args.compatibility:
        print(json.dumps(Runtime().capabilities(),indent=2,ensure_ascii=False));return
    if args.catalog:
        print(json.dumps({"applications":visible_catalog(),"stacks":visible_stacks(),"host":HOST},indent=2,ensure_ascii=False));return
    if sys.version_info<(3,11):fail("Python 3.11 ou superior necessário.")
    if args.wheelhouse and not args.wheelhouse.is_dir():fail("Wheelhouse inexistente.")
    if packaged():
        ensure_runtime()
        if args.web_runtime:return
    elif args.web_runtime or os.environ.get("PRIV_MANAGER_ALPHA7_READY")!="1" or sys.prefix==sys.base_prefix:
        py=ensure_runtime(args.wheelhouse.resolve() if args.wheelhouse else None)
        if args.web_runtime:return
        env=clean_env();env["PRIV_MANAGER_ALPHA7_READY"]="1"
        os.execve(py,[str(py),"-I","-B",str(Path(__file__).resolve()),*sys.argv[1:]],env)
    import uvicorn
    root=private_dir(Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local/share"))/"priv-manager"/"oci")
    fd=os.open(root/"session.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:fail("Já existe um painel Priv Manager ativo para este inventário.")
        manager=Manager(root);cap=manager.rt.capabilities()
        if not args.read_only and not MAC:
            threading.Thread(target=manager.tunnel.monitor_guard,name="priv-manager-tun-monitor",daemon=True).start()
            threading.Thread(target=manager.dns_guard.monitor_guard,name="priv-manager-dns-monitor",daemon=True).start()
        print(f"{cap['system']} · {cap['arch']} · Python {platform.python_version()}")
        print("[OK] FastAPI · Uvicorn · PyYAML")
        print(("[OK] Podman rootless" if cap["rootless"] else "[!] "+(cap["error"] or "Podman rootless indisponível")))
        if MAC:print("macOS experimental · Modo local · Podman Machine · sem Quadlet")
        else:print("[OK] Quadlet" if cap["quadlet"] else "[!] Quadlet indisponível — consulte a compatibilidade")
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1",0));sock.listen(64)
            origin=f"http://127.0.0.1:{sock.getsockname()[1]}";token=secrets.token_urlsafe(32)
            server=uvicorn.Server(uvicorn.Config(make_app(manager,origin,token,args.read_only),proxy_headers=False,access_log=False,log_level="warning",ws="none",http="h11",limit_concurrency=20))
            runtime=os.getenv("XDG_RUNTIME_DIR")
            shortcut_root=root
            if runtime:
                with contextlib.suppress(OSError,Problem):shortcut_root=private_dir(Path(runtime))
            with tempfile.TemporaryDirectory(prefix="priv-manager-",dir=shortcut_root) as d:
                shortcut=Path(d)/"abrir.html"
                atomic(shortcut,f'<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Priv Manager · GuardVPN</title><a href="{origin}/#{token}">Abrir painel</a><script>location.replace("{origin}/#{token}")</script>')
                print("Painel local:",origin,flush=True);print("Acesso privado (se o navegador não abrir):",origin+"/#"+token,flush=True);print("Ctrl+C restaura DNS Guard/TUN gerenciado e encerra o painel, sem parar os serviços instalados.",flush=True)
                if not args.no_browser and (MAC or os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
                    def browse():
                        import webbrowser
                        for _ in range(100):
                            if server.started:
                                if portal_open(shortcut):return
                                opener="/usr/bin/open" if MAC else tool("xdg-open")
                                if opener:
                                    with contextlib.suppress(OSError,Problem):
                                        if run([opener,str(shortcut)],12,False).returncode==0:return
                                webbrowser.open(shortcut.as_uri());return
                            time.sleep(.1)
                    threading.Thread(target=browse,daemon=True).start()
                try:server.run(sockets=[sock])
                except (KeyboardInterrupt, __import__("asyncio").CancelledError):pass
                # A non-daemon worker retains this session's lock until it is done.
                while any(t.name=="priv-manager-operation" and t.is_alive() for t in threading.enumerate()):
                    print("Aguardando operação em curso…",flush=True)
                    for t in threading.enumerate():
                        if t.name=="priv-manager-operation":t.join(1)
                try:
                    with manager.exclusive():
                        j=manager.tunnel.load()
                        if j and j.get("parent")==proc_identity(os.getpid()):print(manager.tunnel.stop())
                except Exception as e:print("Recuperação TUN pendente: "+str(e)+" — use --restore-tunnel.",file=sys.stderr)
                try:
                    with manager.exclusive():
                        j=manager.dns_guard.load()
                        if j and j.get("parent")==proc_identity(os.getpid()):print(manager.dns_guard.stop())
                except Exception as e:print("Recuperação DNS pendente: "+str(e)+" — use --restore-dns.",file=sys.stderr)
                print("Painel encerrado.")
    finally:os.close(fd)
if __name__=="__main__":
    try:main()
    except Problem as e:sys.exit(str(e))
    except KeyboardInterrupt:sys.exit(130)

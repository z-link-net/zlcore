#!/usr/bin/env bash
# 双 zlstackd 端到端验证：两个独立 ipc_path / 网络接口 / ZlstackContext。
# 依赖：root、unshare、ip、bpftool、veth、AF_XDP。
set -euo pipefail
export LC_ALL=C

usage() {
    echo "Usage: $0 ZLSTACKD XDP_OBJECT [EVIDENCE_DIR]" >&2
    exit 2
}

if [[ ${1:-} != --inside ]]; then
    [[ $# -ge 2 && $# -le 3 ]] || usage
    for path in "$@"; do [[ $path == /* ]] || { echo "absolute paths required: $path" >&2; exit 2; }; done
    evidence=${3:-/tmp/zlstack-multi-instance-e2e-$$}
    mkdir -p "$evidence"
    result=0
    unshare --fork --kill-child -n -m -- "$0" --inside "$@" >"$evidence/runner.log" 2>&1 || result=$?
    if (( result == 0 )); then
        printf '{"status":"PASS","exit_code":0}\n' >"$evidence/verdict.json"
    else
        printf '{"status":"FAIL","exit_code":%d}\n' "$result" >"$evidence/verdict.json"
        tail -40 "$evidence/runner.log" >&2
    fi
    exit "$result"
fi
shift
daemon=$1 xdp_object=$2 evidence=${3:-/tmp/zlstack-multi-instance-e2e-$$}

run_dir=$(mktemp -d /tmp/zlstack-multi-instance.XXXXXX)
daemon_a_pid= daemon_b_pid= probe_pid= peer_a_pid= peer_b_pid=
cleanup() {
    for pid in "$peer_a_pid" "$peer_b_pid" "$probe_pid" "$daemon_a_pid" "$daemon_b_pid"; do
        [[ -n $pid ]] || continue
        kill -TERM "$pid" 2>/dev/null || true
    done
    sleep 0.3
    for pid in "$peer_a_pid" "$peer_b_pid" "$probe_pid" "$daemon_a_pid" "$daemon_b_pid"; do
        [[ -n $pid ]] || continue
        kill -KILL "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    rm -rf -- "$run_dir"
}
trap cleanup EXIT

mount --make-rprivate /
mount -t tmpfs -o size=1g tmpfs /dev/shm
mount -t bpf bpf /sys/fs/bpf
ip link set lo up

setup_pair() {
    local prefix=$1 daemon_ip=$2 peer_ip=$3 daemon_mac=$4 peer_mac=$5
    ip link add "${prefix}0" type veth peer name "${prefix}1"
    ip link set "${prefix}0" address "$daemon_mac"
    ip link set "${prefix}1" address "$peer_mac"
    ip addr add "$peer_ip/24" dev "${prefix}1"
    ip link set "${prefix}0" up
    ip link set "${prefix}1" up
    ip neigh replace "$daemon_ip" lladdr "$daemon_mac" nud permanent dev "${prefix}1"
    ip neigh replace "$peer_ip" lladdr "$peer_mac" nud permanent dev "${prefix}0"
    mkdir -p "/sys/fs/bpf/$prefix"
    bpftool prog loadall "$xdp_object" "/sys/fs/bpf/$prefix" type xdp pinmaps "/sys/fs/bpf/$prefix"
    bpftool net attach xdpdrv pinned "/sys/fs/bpf/$prefix/xdp_redirect" dev "${prefix}0"
}

setup_pair za 10.71.0.1 10.71.0.2 02:00:00:00:71:01 02:00:00:00:71:02
setup_pair zb 10.72.0.1 10.72.0.2 02:00:00:00:72:01 02:00:00:00:72:02

write_config() {
    local file=$1 prefix=$2 ip=$3 mac=$4 gateway=$5 ipc=$6 mgmt=$7 diag=$8 proc=$9
    mkdir -p "$proc"
    cat >"$file" <<CONFIG
[global]
debug = false
workers = 1
max_apps = 8
processing_workers = 1
app_shard_count = 1
prometheus_enabled = false
diag_path = "$diag"
mgmt_path = "$mgmt"
ipc_path = "$ipc"
proc_path = "$proc"
[network]
backend = "af_xdp"
interface = "${prefix}0"
ip = "$ip"
mac = "$mac"
netmask = "255.255.255.0"
gateway = "$gateway"
[af_xdp]
queue_count = 1
rx_entries = 1024
tx_entries = 1024
fill_entries = 2048
comp_entries = 2048
bind_flags = 2
hugepages = false
mode = "standalone"
xskmap_pin = "/sys/fs/bpf/$prefix/xsks_map"
portsmap_pin = "/sys/fs/bpf/$prefix/xdp_ports"
[mem]
umem_size_mb = 32
zero_copy = false
CONFIG
}

mkdir -p "$run_dir/a/proc" "$run_dir/b/proc"
write_config "$run_dir/a/config.toml" za 10.71.0.1 02:00:00:00:71:01 10.71.0.2 \
    "$run_dir/a/ipc.sock" "$run_dir/a/mgmt.sock" "$run_dir/a/daemon.diag" "$run_dir/a/proc/"
write_config "$run_dir/b/config.toml" zb 10.72.0.1 02:00:00:00:72:01 10.72.0.2 \
    "$run_dir/b/ipc.sock" "$run_dir/b/mgmt.sock" "$run_dir/b/daemon.diag" "$run_dir/b/proc/"

ZLSTACK_CONFIG_FILE="$run_dir/a/config.toml" "$daemon" >"$evidence/daemon-a.log" 2>&1 & daemon_a_pid=$!
ZLSTACK_CONFIG_FILE="$run_dir/b/config.toml" "$daemon" >"$evidence/daemon-b.log" 2>&1 & daemon_b_pid=$!

for _ in $(seq 1 200); do
    [[ -S $run_dir/a/ipc.sock && -S $run_dir/b/ipc.sock ]] && break
    kill -0 "$daemon_a_pid" && kill -0 "$daemon_b_pid"
    sleep 0.1
done
[[ -S $run_dir/a/ipc.sock && -S $run_dir/b/ipc.sock ]]

ready="$run_dir/ready"
script_dir=$(cd "$(dirname "$0")" && pwd)
peer_a=18080 peer_b=18081
ops=${ZLSTACK_E2E_OPS:-1}
optimize=${OPTIMIZE:-Debug}

(cd "$script_dir/.." && zig build multi-instance-probe -Doptimize="$optimize") >"$evidence/probe-build.log" 2>&1 || { cat "$evidence/probe-build.log" >&2; exit 1; }
(
    ZLSTACK_E2E_IPC_A="$run_dir/a/ipc.sock" \
    ZLSTACK_E2E_IPC_B="$run_dir/b/ipc.sock" \
    ZLSTACK_E2E_READY="$ready" \
    ZLSTACK_E2E_PORT_A="$peer_a" \
    ZLSTACK_E2E_PORT_B="$peer_b" \
    ZLSTACK_E2E_OPS="$ops" \
    timeout 90 "$script_dir/../zig-out/bin/multi_instance_probe"
) >"$evidence/probe.log" 2>&1 & probe_pid=$!

for _ in $(seq 1 200); do
    [[ -f $ready ]] && break
    kill -0 "$probe_pid" || { cat "$evidence/probe.log" >&2; exit 1; }
    sleep 0.1
done
[[ -f $ready ]]

python3 -u "$script_dir/multi_instance_peer.py" 10.71.0.1 "$peer_a" A "$ops" >"$evidence/peer-a.log" 2>&1 & peer_a_pid=$!
python3 -u "$script_dir/multi_instance_peer.py" 10.72.0.1 "$peer_b" B "$ops" >"$evidence/peer-b.log" 2>&1 & peer_b_pid=$!

wait "$peer_a_pid"; peer_a_pid=
wait "$peer_b_pid"; peer_b_pid=
wait "$probe_pid"; probe_pid=

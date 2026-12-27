"""只读取标准 Linux ARM64 构建库的指定作业，各组按派发顺序锁定。"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path("cm/xtask/src/ci").resolve()))
from environment import execution_inputs
from monitor import api
from nextest import digest, passed
from performance import document, emit, paired, rust_intervals, service_times
from proof import decode
from retention import summary
from review import require
from timeline import intervals, job_times, timestamp

MAIN = "271b476b9fd194f3cf88adf6024bb7ce9abd0c80"
BASE = "3e3fa34fce00801101870a06433bb6048039f4ef"
CANDIDATE = "40e2dd727a5548265ba3c00c291cfb3629b56213"
WORKER = "9f1ff172a01f4c69bddbbe1c789bfdc43e02fdce"
REPO = "DS-Dev-Org/CM-build-linux-arm64"
URL = f"repos/{REPO}/actions"
PAIRS = [
    [[{"id":52171772802,"created_at":"2026-12-27T21:08:34Z","jobs":[[161328312058,"2026-12-27T21:08:41Z","2026-12-27T21:09:14Z"],[161328564084,"2026-12-27T21:09:21Z","2026-12-27T21:09:58Z"]],"dispatch":[17999379813,"sha256:058af03d3a6e58e9e93c9110c0038b26e4f47d8c2a429e3de5d75e80717126da"]},52171933226],[{"id":52171782961,"created_at":"2026-12-27T21:08:39Z","jobs":[[161328345886,"2026-12-27T21:08:46Z","2026-12-27T21:09:17Z"],[161328580703,"2026-12-27T21:09:24Z","2026-12-27T21:10:03Z"]],"dispatch":[18000691635,"sha256:82a3637cec5113a33af2efb49d4ea65fab0239b9df8909cd72358cc6fd1348c0"]},52171942269]],
    [[{"id":52174598084,"created_at":"2026-12-27T21:32:04Z","jobs":[[161337478724,"2026-12-27T21:32:11Z","2026-12-27T21:32:36Z"],[161337682916,"2026-12-27T21:32:54Z","2026-12-27T21:33:31Z"]],"dispatch":[18002105843,"sha256:bee5a11a3ea0c9462e2c29a6d84ecde98d4774fd169de202f68fb73477d8e84f"]},52174760633],[{"id":52174587610,"created_at":"2026-12-27T21:31:59Z","jobs":[[161337445584,"2026-12-27T21:32:17Z","2026-12-27T21:32:46Z"],[161337743023,"2026-12-27T21:32:56Z","2026-12-27T21:33:32Z"]],"dispatch":[18001683461,"sha256:cdd49e97e09def6889803cf2349248a50061126484f8a3f0c59eac31f4519ab1"]},52174763150]],
    [[{"id":52174609177,"created_at":"2026-12-27T21:32:10Z","jobs":[[161337513355,"2026-12-27T21:32:17Z","2026-12-27T21:32:49Z"],[161337762218,"2026-12-27T21:32:55Z","2026-12-27T21:33:32Z"]],"dispatch":[18001233158,"sha256:c6b7a683af6a1309c37e391dbff8c219e585aee1e2418be993a60b6e0ad6ef1a"]},52174767214],[{"id":52174619860,"created_at":"2026-12-27T21:32:15Z","jobs":[[161337550445,"2026-12-27T21:32:24Z","2026-12-27T21:32:58Z"],[161337825209,"2026-12-27T21:33:05Z","2026-12-27T21:33:42Z"]],"dispatch":[18002475084,"sha256:6e0e75a3a9d63f32b738b93af1b68deef8b6c0004c45129b66f350c7352795a7"]},52174786346]],
    [[{"id":52174639475,"created_at":"2026-12-27T21:32:25Z","jobs":[[161337616069,"2026-12-27T21:32:32Z","2026-12-27T21:33:01Z"],[161337846348,"2026-12-27T21:33:09Z","2026-12-27T21:33:46Z"]],"dispatch":[18001479097,"sha256:d85e6c4fa4df9fc241d8b8af12152a306012e00b43a943a64b147efc1cc21c99"]},52174794292],[{"id":52174629716,"created_at":"2026-12-27T21:32:20Z","jobs":[[161337582874,"2026-12-27T21:32:29Z","2026-12-27T21:33:02Z"],[161337851625,"2026-12-27T21:33:19Z","2026-12-27T21:33:54Z"]],"dispatch":[18001896764,"sha256:e4fe0e81a8adbbe44698a25f4d1383d6348f015d970549381e8981b3ec79da36"]},52174807980]],
    [[{"id":52174649909,"created_at":"2026-12-27T21:32:30Z","jobs":[[161337650256,"2026-12-27T21:32:38Z","2026-12-27T21:33:13Z"],[161337925133,"2026-12-27T21:33:18Z","2026-12-27T21:33:49Z"]],"dispatch":[18002395862,"sha256:61ac2a100747c7c728ef405ae4c7a0ed7c8e75e62c37ca5d3715e7c02cf33f20"]},52174801148],[{"id":52174660397,"created_at":"2026-12-27T21:32:36Z","jobs":[[161337685485,"2026-12-27T21:32:54Z","2026-12-27T21:33:25Z"],[161338005576,"2026-12-27T21:33:32Z","2026-12-27T21:34:11Z"]],"dispatch":[18002171686,"sha256:93a7326a13142708eab8f40406ded36c272687b42ffbf7a239edfac18de0e8a2"]},52174842459]],
]


def receipt(items, run, label, name):
    key = f"cm-{label}-{run['id']}-1"
    item, = [i for i in items if i["name"] == key]
    source = item["workflow_run"]
    require(not item["expired"] and source["id"] == run["id"] and source["head_sha"] == WORKER
            and source["head_branch"] == "ci-test" and 0 < item["size_in_bytes"] <= 8 << 20, key)
    raw = api(f"{URL}/artifacts/{item['id']}/zip", binary=True)
    return [item["id"], item["digest"]], decode(raw, item, name)


def check_run(run_id, controller, sha):
    path = f"{URL}/runs/{run_id}"
    run = api(path)
    require(run["id"] == run_id and run["repository"]["full_name"] == REPO and run["run_attempt"] == 1
            and run["event"] == "workflow_dispatch" and run["head_sha"] == WORKER
            and run["head_branch"] == "ci-test" and run["path"] == ".github/workflows/build.yml"
            and run["conclusion"] == "success", "运行归属")
    jobs = api(path + "/attempts/1/jobs")["jobs"]
    job, = [j for j in jobs if j["conclusion"] != "skipped"]
    require(job["name"] == "verify" and job["conclusion"] == "success" and job["labels"] == ["ubuntu-26.04-arm"]
            and job["head_sha"] == WORKER and all(j["name"] in ("verify", "native-smoke") for j in jobs), "作业")
    items = api(path + "/artifacts")["artifacts"]
    route, route_data = receipt(items, run, "route", "route.json")
    artifact, raw = receipt(items, run, "test-report", "cache-report.json")
    metrics, compact = receipt(items, run, "performance-worker", "summary.json")
    plan = route_data["plan"]
    require(plan["source"]["sha"] == raw["sha"] == sha and plan["source"] == raw["source"]
            and plan["dispatch"] == raw["dispatch"] == dict(sha=MAIN, run_id=controller["id"], attempt=1)
            and plan["worker"] == raw["worker"] and raw["worker"]["sha"] == WORKER
            and plan["reuse"] == raw["reuse"] == "rebuild" and plan["pipeline"] == "standard"
            and plan["stages"] == ["setup","compile","test","report"] and not plan["suites"]
            and raw["run_id"] == run_id and raw["attempt"] == 1 and plan["cache"]["write"] is False
            and raw["cache_write"] is False and all(v["status"] == "not_allowed" for v in raw["save"].values()),
            "派发和缓存边界")
    # 汇总由 Python 直接写出，worker 的完整报告由 Rust 解析后再写出。
    measured = document(raw, "worker")
    require(compact == summary(measured), "Python 汇总原件")
    stored = json.loads(subprocess.check_output(["cm/target/debug/report_roundtrip"],
                        input=json.dumps(measured, ensure_ascii=False, allow_nan=False).encode()))
    require(raw["performance"] == stored, "Rust 持久化原件")
    rate = measured["caches"]["sccache"]
    require(rate["requests"] > 0 and rate["rate"] == rate["hits"] / rate["requests"], "原始命中率")
    print("cache evidence", run_id, rate["hits"], rate["requests"], rate["rate"], stored["caches"]["sccache"]["rate"])
    test, = raw["rust_tests"]
    ev = test["evidence"]
    programs = raw["programs"]
    inputs = test["inputs"]
    require(raw["tests"] == "passed" and raw["required_stages_passed"] and test["starts"] == 1
            and test["retries"] == 0 and passed(test) and test["counts"]["passed"] == 252
            and test["counts"]["ignored"] == 9 and test["counts"]["unrun"] == 0
            and ev["junit"] == test["sha256"] and ev["workflow"] == WORKER and ev["repository"] == REPO
            and ev["run"] == str(run_id) and ev["attempt"] == "1" and ev["passed"] and ev["uuid"] == test["uuid"]
            and digest(test["selection"]) == inputs["selection"] and digest(inputs) == test["fingerprint"] == ev["execution"]
            and digest(ev) == test["evidence_sha256"], "测试执行及清单")
    require(len(programs) == 26 and raw["compile_counts"] == dict.fromkeys(programs, 1)
            and all(p["action"] == "compiled" and not p["unknown"] for p in programs.values())
            and sorted(p["sha256"] for k,p in programs.items() if k != "host")
            == sorted([*inputs["binaries"].values(), *inputs["mods"].values()]), "程序与实际执行")
    info = raw["environments"]["worker"]
    require(info["identity"]["execution"] == "native" and info["identity"]["arch"] == "aarch64", "架构")
    step_data = job_times(run, [job])
    row = document(raw, "worker", job["steps"])
    hosts = row["observations"]["host"]
    (a,b), = hosts["intervals_us"]
    named = {s["name"]: (timestamp(s["started_at"]), timestamp(s["completed_at"]))
             for s in job["steps"] if s["conclusion"] == "success"}
    service = service_times(job["steps"])
    early, finish = named["准备并编译"]
    require(early <= a/1e6 < b/1e6 <= finish, "独立 Host 编译区间")
    # 先扣除独立 Host，合并容器初始化、缓存、引导、Rust 步骤和进程内实测区间。
    service["prepare"].extend([named["Initialize containers"], (early,a/1e6), (b/1e6,finish)])
    service["rust"] = [named["工作区测试"]]
    full = rust_intervals(raw["measurements"], raw["compiler_runs"], service)
    require(full["host"] == hosts and not any(left < b and right > a for left,right in full["rust"]["intervals_us"]),
            "重复计入 Host")
    return run, job, step_data, raw, test, row, full, dict(route=route, raw=artifact, summary=metrics)


def sample(item, sha):
    controller, run_id = item
    run, job, timing, raw, test, row, full, receipts = check_run(run_id, controller, sha)
    url = f"{URL}/jobs/{job['id']}/logs"
    try:
        data = api(url, binary=True)
    except subprocess.CalledProcessError as exc:
        if b"--allow-escape-sequences" not in exc.stderr:
            raise
        data = subprocess.check_output(["gh", "api", url, "--allow-escape-sequences"])
    container, = re.findall(r"(?m)^\S+ Digest: sha256:([0-9a-f]{64})\s*$", data.decode(errors="replace"))
    for name in ("sccache", "deps"):
        key = raw["restore"][name]["key"]
        require(data.count(f"Cache restored from key: {key}".encode()) == 1, "还原键")
    issues = row["gaps"] + timing["jobs"][0]["gaps"] + [g for s in timing["steps"] for g in s["gaps"]]
    for key in ("setup","compile","test","report"):
        m = raw["measurements"][key]
        if not (m["logical_cpu"] == m["cargo_build_jobs"] == m["bootstrap_jobs"] == 4):
            issues.append(key+"-jobs")
        if m["resources"]["samples"] < 2 or m["resources"]["cpu_seconds"] is None:
            issues.append(key+"-cpu")
    slots = test["trace"]["jobs"]
    if slots["unknown"] or slots["observed"] != [4] or slots["slots"] != [4] or not 0 < slots["peak"] <= 4:
        issues.append("author-slots")
    inputs = execution_inputs(test["inputs"], "rust")
    require(digest(inputs) == test["effective"], "执行指纹")
    linked, constant = {}, {}
    for k,v in inputs.pop("binaries").items():
        affected = k.split("::")[0] in ("cm-runtime","cm-cli","cargo-cm","aux-cargo-cm")
        (linked if affected else constant)[k] = v
    require(len(linked) == 17 and len(constant) == 7 and len(inputs["mods"]) == 1, "依赖范围")
    constant["host"] = raw["programs"]["host"]["sha256"]
    constant.update(inputs["mods"])
    worker = timing["jobs"][0]
    trigger = timestamp(controller["created_at"])
    end = worker["end"]
    waits = [(worker["ready"], worker["start"])]
    ready = trigger
    cost = worker["runner"]
    for ident, start, finish in controller["jobs"]:
        start, finish = timestamp(start), timestamp(finish)
        require(ready <= start <= finish <= end, "主仓时间线")
        cost += finish - start
        waits.append((ready, start))
        ready = finish
    require(trigger <= worker["ready"] <= ready, "派发时间")
    details = dict(controller=controller, worker=worker, artifact=receipts, phase=row["service"],
                   host=full["host"], rust=full["rust"], resources=row["resources"],
                   fixture=test["trace"]["fixture"], slots=slots, junit=test["sha256"], uuid=test["uuid"],
                   requests=row["compilation"]["workspace"], compiles=raw["compile_counts"],
                   selection=test["counts"], execution=test["effective"], host_sha=constant["host"],
                   kernel=raw["environments"]["worker"]["audit"]["release"],
                   linked=linked, constant=constant, restore=raw["restore"], caches=row["caches"])
    return dict(entry="worker", platform="linux-arm64", pipeline="standard", scenario="warm", mode="rebuild",
                experiment="test.zlib-rs.opt-level=2", source=BASE, revision=sha, baseline=MAIN,
                assertions=digest(inputs), selection=inputs["selection"], case_inventory=digest(test["selection"]),
                resources=["ubuntu-26.04-arm",4,container], toolchain=digest(raw["environments"]["worker"]["tools"]),
                artifacts=digest([constant, sorted(linked)]), cache=digest(raw["restore"]), result=digest(test["counts"]),
                executed=row["executed"], status=run["conclusion"], issues=issues, origin=f"{REPO}/{run_id}/1/{job['id']}",
                rust=full["rust"]["seconds"], rust_us=full["rust"]["duration_us"], runner=cost, wall=end-trigger,
                queue=intervals(waits)["seconds"], evidence=details)


pairs = [[sample(a, BASE), sample(b, CANDIDATE)] for a,b in PAIRS]
for side in zip(*pairs):
    if len({digest(s["evidence"]["linked"]) for s in side}) != 1:
        for s in side:
            s["issues"].append("unstable-linked-programs")
for left, right in pairs:
    a,b = left["evidence"]["linked"], right["evidence"]["linked"]
    if set(a) != set(b) or any(a[k] == b[k] for k in a):
        left["issues"].append("unexpected-profile-impact")
result = paired(pairs)
print(result["summary"])
with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
    emit([result], f)
    print("\n| 基线作业 | 候选作业 | Rust 秒 | 夹具归档秒 | 加载秒 | 降幅或排除原因 |\n|---|---|---|---|---|---|", file=f)
    for pair in result["pairs"]:
        left, right = pair["baseline"], pair["candidate"]
        sides = left, right
        jobs = [s["evidence"]["worker"]["id"] for s in sides]
        times = " → ".join(f"{s['rust']:.3f}" for s in sides)
        archive, load = [" → ".join(f"{s['evidence']['fixture'][key]['seconds']:.3f}" for s in sides)
                         for key in ("archive","load")]
        status = ", ".join(pair["excluded"]) or f"{pair['reduction']:.3f}%"
        print(f"| {jobs[0]} | {jobs[1]} | {times} | {archive} | {load} | {status} |", file=f)
Path("worker-pairs.json").write_text(json.dumps(result, ensure_ascii=False, allow_nan=False), encoding="utf-8")

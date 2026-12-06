#!/usr/bin/env python3
"""Mutation sweep: each mutant plants one known-dangerous bug in src/bft/gossipBft.ts and runs the
whole test suite on an isolated copy. A mutant the suite does not kill means a test has no teeth.
The unmutated CONTROL runs first under identical settings; if it fails, the sweep is void.
usage: python3 scripts/mutation_sweep.py [repo=.] [out=mutation-results.jsonl]   (stdlib only)"""
import json, os, shutil, subprocess, sys, tempfile, time

REPO = sys.argv[1] if len(sys.argv) > 1 else '.'
OUT = sys.argv[2] if len(sys.argv) > 2 else 'mutation-results.jsonl'
G = 'src/bft/gossipBft.ts'
MUTANTS = [
    ("M1_no_echo_lock", G, "    if (this.echoLock.has(slot)) return;\n    if (!this.stateAcceptable(p)) return this.reject('state-invalid');", "    if (!this.stateAcceptable(p)) return this.reject('state-invalid');"),
    ("M2_quorum_2f_plus_1", G, "return Math.floor((n + faultBound(n)) / 2) + 1;", "return 2 * faultBound(n) + 1;"),
    ("M3_no_domain_separation", G,
     "utf8(canonicalJson({ t: 'bft/echo/v2', chain: e.chain, deviceId: e.deviceId, epoch: e.epoch, view: e.view, prevHash: e.prevHash, stateHash: e.stateHash, voter: e.voter }));",
     "utf8(canonicalJson({ t: 'bft/propose/v2', chain: e.chain, deviceId: e.deviceId, epoch: e.epoch, view: e.view, prevHash: e.prevHash, stateHash: e.stateHash, proposer: e.voter }));"),
    ("M4_no_stale_epoch_guard", G, "      if (p.epoch <= h.epoch) {\n        const mine", "      if (false && p.epoch <= h.epoch) {\n        const mine"),
    ("M5_no_designated_proposer_check", G, "  if (p.proposer !== designatedProposer([...m.members.keys()], m.chain, p.deviceId, p.epoch, p.view)) return false;\n", ""),
    ("M6_cert_counts_duplicates", G, "    if (seen.has(e.voter)) continue;\n", ""),
    ("M7_second_votes_counted", G, "      return; // duplicates and second votes are never counted\n    }\n    this.firstEchoBy.set(voterKey, e);", "    }\n    this.firstEchoBy.set(voterKey, e);"),
    ("M8_quorum_off_by_one", G, "    if (!tally || tally.size < this.q) return;", "    if (!tally || tally.size < this.q - 1) return;"),
    ("M9_no_boundary_normalisation", G, "    return { kind: 'propose', chain, deviceId, epoch, view, prevHash, stateHash, proposer, state: st.value, sig };", "    return { kind: 'propose', chain, deviceId, epoch, view, prevHash, stateHash, proposer, state, sig };"),
    ("M10_receive_can_throw", G, "    try {\n      fn();\n    } catch (e) {\n      this.reject('internal-error');\n      this.lastInternalError = String(e);\n    }\n    if (this.draining) return;", "    fn();\n    if (this.draining) return;"),
    ("M11_evidence_trusts_one_side", G, "    if (!a || !b || !certificateVoters(m, a) || !certificateVoters(m, b)) return false;", "    if (!a || !b || !certificateVoters(m, b)) return false;"),
    ("M12_no_proposal_lock", G, "    if (prior) {\n      if (prior.stateHash === sha256Hex(st.canon)) return prior;", "    if (false && prior) {\n      if (prior.stateHash === sha256Hex(st.canon)) return prior;"),
    ("M13_no_depth_cap", "src/bft/canonical.ts", "export const MAX_CANONICAL_DEPTH = 64;", "export const MAX_CANONICAL_DEPTH = 1_000_000;"),
    ("M14_validity_predicate_ignored", G, "    if (!this.stateAcceptable(p)) return this.reject('state-invalid');\n", ""),
]

def main():
    work = tempfile.mkdtemp(prefix='bft-mutants-')
    rows = []
    # CONTROL ARM FIRST: the unmutated tree under the identical harness settings must pass, or every
    # "kill" below could be the harness failing on its own (this happened once: 2 ML-DSA seeds).
    for name, path, old, new in [("CONTROL_unmutated", G, "", "")] + MUTANTS:
        dst = os.path.join(work, name)
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(REPO, dst, ignore=shutil.ignore_patterns('node_modules', '.git'))
        os.symlink(os.path.join(os.path.abspath(REPO), 'node_modules'), os.path.join(dst, 'node_modules'))
        src = open(os.path.join(dst, path)).read()
        if name.startswith("CONTROL"):
            pass
        elif src.count(old) != 1:
            rows.append({"mutant": name, "verdict": "NOT_APPLIED", "why": f"anchor found {src.count(old)} times"}); print(json.dumps(rows[-1]), flush=True); continue
        if not name.startswith("CONTROL"):
            open(os.path.join(dst, path), 'w').write(src.replace(old, new))
        t0 = time.time()
        env = dict(os.environ, BFT_FUZZ_SEEDS='120', BFT_FUZZ_MLDSA_SEEDS='2')
        p = subprocess.run(['node', '--test', '--test-reporter=tap'] + sorted(f'test/{f}' for f in os.listdir(os.path.join(dst, 'test')) if f.endswith('.test.ts')),
                           cwd=dst, capture_output=True, text=True, env=env, timeout=900)
        failed = [l.split(' - ', 1)[1].strip() for l in p.stdout.splitlines() if l.startswith('not ok') and ' - ' in l]
        if name.startswith("CONTROL"):
            rows.append({"mutant": name, "verdict": "CONTROL_PASS" if p.returncode == 0 else "CONTROL_FAIL", "rc": p.returncode, "failing": failed[:6]})
            print(json.dumps(rows[-1]), flush=True)
            shutil.rmtree(dst, ignore_errors=True)
            if p.returncode != 0:
                print("CONTROL FAILED: the sweep would be void; aborting"); return 2
            continue
        rows.append({"mutant": name, "verdict": "KILLED" if p.returncode != 0 else "LIVED", "rc": p.returncode,
                     "killing_tests": failed[:6], "secs": round(time.time() - t0, 1)})
        print(json.dumps(rows[-1]), flush=True)
        shutil.rmtree(dst, ignore_errors=True)
    with open(OUT, 'w') as fh:
        for r in rows: fh.write(json.dumps(r) + "\n")
    muts = [r for r in rows if not r["mutant"].startswith("CONTROL")]
    lived = [r for r in muts if r["verdict"] != "KILLED"]
    print(f"KILLED {len(muts) - len(lived)}/{len(muts)}; not killed: {[r['mutant'] for r in lived]}")
    return 1 if lived else 0

sys.exit(main())

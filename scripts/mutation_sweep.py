#!/usr/bin/env python3
"""Mutation sweep: each mutant plants one known-dangerous bug in src/bft/gossipBft.ts and runs the
whole test suite on an isolated copy. A mutant the suite does not kill means a test has no teeth.
The unmutated CONTROL runs first under identical settings; if it fails, the sweep is void.
usage: python3 scripts/mutation_sweep.py [repo=.] [out=mutation-results.jsonl]   (stdlib only)"""
import json, os, shutil, subprocess, sys, tempfile, time

REPO = sys.argv[1] if len(sys.argv) > 1 else '.'
OUT = sys.argv[2] if len(sys.argv) > 2 else 'mutation-results.jsonl'
G = 'src/bft/gossipBft.ts'
C = 'src/bft/canonical.ts'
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
    ("M11_evidence_trusts_one_side", G, "    if (!certificateVoters(m, a) || !certificateVoters(m, b)) return false;", "    if (!certificateVoters(m, b)) return false;"),
    ("M12_no_proposal_lock", G, "    if (prior) {\n      if (prior.stateHash === sha256Hex(st.canon)) return structuredClone(prior);", "    if (false && prior) {\n      if (prior.stateHash === sha256Hex(st.canon)) return structuredClone(prior);"),
    ("M13_no_depth_cap", "src/bft/canonical.ts", "export const MAX_CANONICAL_DEPTH = 64;", "export const MAX_CANONICAL_DEPTH = 1_000_000;"),
    ("M14_validity_predicate_ignored", G, "    if (!this.stateAcceptable(p)) return this.reject('state-invalid');\n", ""),
    # --- second adversarial round (2026-12-06): every layer of the ownership boundary gets its own mutant
    ("M15_egress_shares_reference", G, "      this.cfg.send(to, structuredClone(msg));", "      this.cfg.send(to, msg);"),
    ("M16_padding_regossiped", G, "echoes: echoes.slice(0, this.q) }));", "echoes: c.echoes }));"),
    ("M17_no_deep_freeze", G, "    seen.add(v);\n    Object.freeze(v);\n", "    seen.add(v);\n"),
    ("M18_certificateAt_returns_stored", G, "    return c ? structuredClone(c) : undefined;", "    return c;"),
    ("M19_kind_read_twice", G, "        const p = proposalFields(r);", "        const p = normaliseProposal(msg);"),
    ("M20_echoes_length_reread", G, "    for (let i = 0; i < len; i++) {\n      const e = echoes[i]", "    for (let i = 0; i < echoes.length; i++) {\n      const e = echoes[i]"),
    ("M21_proxy_state_accepted", C, "  if (types.isProxy(o)) throw new TypeError('canonicalJson: a Proxy is not data (it can answer differently on every read)');\n", "  void types;\n"),
    ("M22_array_length_reread", C, "      for (let i = 0; i < len; i++) {\n        if (!Object.prototype.hasOwnProperty.call(o, i))", "      for (let i = 0; i < o.length; i++) {\n        if (!Object.prototype.hasOwnProperty.call(o, i))"),
    ("M23_evidence_stored_mutable", G, "    this.evidenceLog.push(deepFreeze(structuredClone(ev)));", "    this.evidenceLog.push(structuredClone(ev));"),
    ("M24_evidence_accessor_internal", G, "    return Object.freeze([...this.evidenceLog]);", "    return this.evidenceLog;"),
    ("M25_membership_by_reference", G, "    for (const [id, pk] of cfg.members) members.set(id, Uint8Array.from(pk));\n    this.cfg = { ...cfg, members, secretKey: Uint8Array.from(cfg.secretKey) };", "    for (const [id, pk] of cfg.members) members.set(id, pk);\n    this.cfg = cfg;"),
    ("M26_propose_returns_stored", G, "      if (prior.stateHash === sha256Hex(st.canon)) return structuredClone(prior);", "      if (prior.stateHash === sha256Hex(st.canon)) return prior;"),
    ("M27_evidence_kind_reread", G, "    if (kind === 'proposer-equivocation') {\n      const x = normaliseProposal(a)", "    if (r.kind === 'proposer-equivocation') {\n      const x = normaliseProposal(a)"),
    ("M28_safety_kind_read_twice", G, "    const k = e.kind; // read once\n    return k === 'conflicting-certificates' || k === 'fork';", "    return e.kind === 'conflicting-certificates' || e.kind === 'fork';"),
    ("M29_budget_overcounts", C, "      spend(budget, 2 + Math.max(0, len - 1));", "      spend(budget, 3 + Math.max(0, len - 1));"),
    ("M30_budget_undercounts", C, "      spend(budget, key.length + 1);", "      spend(budget, key.length);"),
    ("M31_hole_read_through_prototype", C, "        if (!Object.prototype.hasOwnProperty.call(o, i)) throw", "        if (!(i in o)) throw"),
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
        conc = os.environ.get('BFT_TEST_CONCURRENCY')  # bound the per-mutant test fan-out on a shared box
        p = subprocess.run(['node', '--test', '--test-reporter=tap'] + ([f'--test-concurrency={conc}'] if conc else []) + sorted(f'test/{f}' for f in os.listdir(os.path.join(dst, 'test')) if f.endswith('.test.ts')),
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

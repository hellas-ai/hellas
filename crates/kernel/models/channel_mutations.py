"""Apply one rule change at a time and require its named Quint witness to fail."""
from pathlib import Path
import shutil
import subprocess
import sys


# One production edit per mutant. The named control reuses the corresponding
# model predicate on its reachable witness. Source files stay untouched.
MUTANTS = [
    ("P7 aliased single signer", "aliasStatement", "not(x.offer.aliased) or ownerLabel", "true"),
    ("I1 valueConserved", "conservation", 'fees: s.fees + fee', 'fees: s.fees'),
    ("I2 potsSolvent", "solvency", 'byM = min(t.deposit - v - byU, m)', "byM = m"),
    ("I3 forfeitExact", "forfeit", "lost = v + byU + byM", "lost = v + u + m"),
    ("I4 provenExact", "proven", "Understate => o.opener and o.floor > o.claim", "Understate => not(o.opener) or o.floor > o.claim"),
    ("I5 attributionExact", "attribution", 'byU = min(t.deposit - v, u)', 'byU = min(t.deposit - v, u + m)'),
    ("I6 routeExact", "route", 'award = min(lost, t.award)', "award = 0"),
    ("I6 routeExact / destination", "route", 'dest: t.dest, capLeft:', 'dest: Outside(1), capLeft:'),
    ("I7 potsDoNotMix / debit debt from deposit", "pots", 'capLeft = t.cap - debt\n    val depositLeft = t.deposit - lost',
     'capLeft = t.cap\n    val depositLeft = t.deposit - lost - debt'),
    ("I7 potsDoNotMix / debit penalty from cap", "pots", 'capLeft = t.cap - debt\n    val depositLeft = t.deposit - lost',
     'capLeft = t.cap - debt - lost\n    val depositLeft = t.deposit'),
    ("I7 potsDoNotMix / lane-dependent forfeiture", "pots", "lost = v + byU + byM", 'lost = min(t.deposit, v + u + m + debt)'),
    ("I8 oneDisposition", "count", 'x.dispositions + bit(o.slashed)', 'x.dispositions + 2 * bit(o.slashed)'),
    ("I9 slashHasProof", "wrongWorker", " or not(ownJob) or", " or"),
    ("I10 lanesMonotone", "floor", " or m.amount <= s.b.lane", ""),
    ("I11 one resolution", "statement", "(not(raise) and s.a.how != Unresolved) or ", ""),
    ("I12 submitted floor", "preserved", "lane: if (raise) m.amount else s.b.lane", "lane: s.b.lane"),
    ("M3 repeat raises", "lateCertificate", "(not(raise) and s.a.how != Unresolved)", "(s.a.how != Unresolved)"),
    ("M3 immutable first resolution", "lateCertificate", "val first = s.a.how == Unresolved", "val first = true"),
    ("M3 opener can raise", "openerRaise", "(not(raise) and s.a.how != Unresolved)", "(s.a.opener or (not(raise) and s.a.how != Unresolved))"),
    ("A5 one-block window", "oneBlockResponse", "t.w >= 2, t.filing", "t.w >= 1, t.filing"),
    ("K2 full response interval", "fullRaiseWait", "and s.height >= s.t0 + s.terms.w\n  pure def drained", "\n  pure def drained"),
    ("I13 honestNotPenalisedForCheating", "honestWorker", '(r.body == 2 or (j.results.size() > 0', '(false or (j.results.size() > 0'),
    ("I14 timelyNotDefaulted", "timelyCharge", 'defaulted: defaultDue(s, x), exit:', 'defaulted: defaultDue(s, x) or x.how == Conceded, exit:'),
    ("I15 coverage / O5", "filingMargin", 'if (st) t.e >= span(t) + t.filing', "if (st) t.e > 0"),
    ("I15 coverage / second filing", "secondProof", 'if (s.a.slashed) "already slashed"', 'if (false) "already slashed"'),
    ("I16 windows / W", "window", 's.height >= s.t0 + s.terms.w) "turn ended"', 's.height > s.t0 + s.terms.w) "turn ended"'),
    ("I16 windows / E", "evidenceWait", "and s.height >= s.t0 + s.terms.e and s.height >=", "and s.height >="),
    ("I17 delegationBounded / route", "scope", "and x.dest == sc.remainder and x.jobPriceMax", "and x.jobPriceMax"),
    ("I17 delegationBounded / plain input", "plain", '| _ => false\n        }),', '| _ => true\n        }),'),
    ("I17 delegationBounded / mixed inputs", "mixedScope", " and xs.nth(i).delegation == common", ""),
    ("I18 expiryConditional", "expiryLimit", " and rentUntil(t) <= sc.expiry", ""),
    ("I19 jobTiming", "jobPrice", "and j.price > 0 and j.price <= x.offer.terms.jobPriceMax", "and j.price > 0"),
    ("I20 coveredExact", "covered", "val lost = v + byU + byM", 'val lost = min(t.deposit, v + u)'),
    ("I21 mirror", "mirror", "Result = if (e.sideB) swapResult", 'Result = if (e.sideB and e.msg == cert(1)) Rejected("side B disabled") else if (e.sideB) swapResult'),
    ("I22 uncoveredExact / uncapped miss", "marginal", "lost = v + byU + byM", 'lost = min(t.deposit, v + u) + m'),
    ("I23 haltFreezes", "halt", "Accepted({...s, a: resolved", "Accepted({...s, height: s.height + 1, a: resolved"),
    ("P5 payer tag", "payerTag", "not(m.payerIsOther) or not(s.b.signed", "not(s.b.signed"),
    ("J4 same-block anchor", "sameBlock", "j.anchor < (if (s.kind == Absent)", "j.anchor <= (if (s.kind == Absent)"),
    ("O4 lifetime cap", "lifetime", "rentUntil(t) <= s.height + lifetime,", ""),
    ("O6 penalty exceeds deposit", "penaltyLimit", ' and amount(x.penalty, k) <= x.deposit', ""),
    ("G1 neutral turns carry miss", "neutralMiss", 'defaulted: defaultDue(s, x), exit:', 'defaulted: defaultDue(s, x) and s.kind == SignedStart, exit:'),
    ("I4 premature miss", "earlyMiss", 'defaulted: defaultDue(s, x), exit:', 'defaulted: x.how == Unresolved, exit:'),
    ("A8 uncovered terms admitted", "saturatedMiss", 'termsOK(a.terms, b.terms), termsOK', 'covered(a.terms), covered(b.terms), termsOK(a.terms, b.terms), termsOK'),
    ("K1 recorded default", "agreedDefault", 'defaulted: defaultDue(s, x), exit:', 'defaulted: defaultDue(s, x) and not(agreed), exit:'),
    ("G2 immediate bilateral close", "immediateAgreement", 'if (currentConsent(s, s.a, s.b)', 'if (s.kind != Absent and s.height >= s.t0 + s.terms.e and currentConsent(s, s.a, s.b)'),
    ("M8 evidence preserves deadline", "evidenceDeadline", 'start(s, Evidence) else s', 'start(s, Evidence) else {...s, t0: s.height}'),
    ("A3 flat close fee", "feePayoff", "if (agreed) agreedFee else contestedFee", '(if (agreed) agreedFee else contestedFee) + bit(b.bill.keep + a.bill.toOther > 0)'),
    ("I12 initial submitted floor", "openerRaise", "submitted: i.owed", "submitted: s.a.durable"),
]


def main(destination: Path) -> None:
    source = Path(__file__).resolve().parent
    destination.mkdir(parents=True, exist_ok=False)
    for file in ("deposit_scope.qnt", "channel_tests.qnt"):
        shutil.copyfile(source / file, destination / file)
    originals = {name: (source / name).read_text() for name in ("channel.qnt", "channel_settlement.qnt")}
    for name, content in originals.items():
        (destination / name).write_text(content)
    command = ["quint", "test", "channel_tests.qnt", "--max-samples=1", "--seed=0x2026", "--verbosity=2"]
    subprocess.run(command, cwd=destination, check=True)
    for index, (property_name, test, rule, replacement) in enumerate(MUTANTS, 1):
        matches = [name for name, content in originals.items() if rule in content]
        if len(matches) != 1 or originals[matches[0]].count(rule) != 1:
            sys.exit(f"{test}: expected exactly one production rule match")
        name = matches[0]
        model = destination / name
        model.write_text(originals[name].replace(rule, replacement))
        run = subprocess.run(command + ["--match", "^" + test + "Test$"], cwd=destination,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (destination / f"{index:02}-{test}.log").write_text(run.stdout)
        if run.returncode != 1 or "1 failed" not in run.stdout or test + "Test failed" not in run.stdout:
            sys.exit(f"{test}: unconfirmed mutation result\n{run.stdout}")
        print(f"{index:02} {property_name} | {test}Test | exit {run.returncode} | 1 failed", flush=True)
        model.write_text(originals[name])


if __name__ == "__main__":
    main(Path(sys.argv[1]))

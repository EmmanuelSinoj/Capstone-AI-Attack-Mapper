# TC6 Part B: decision rule on existing v5 evidence. Run from the repo root (Capstone-AI-Attack-Mapper).
# --no-log keeps auto_hardening\history.jsonl untouched. decide.py never activates anything.
$ev  = "ai-attack-mapper\evaluation\test_evidence\TC6"
$ah  = "ai-attack-mapper\auto_hardening"
$res = "evidence_v5\live_results_v1_20261027_v6-2_vs_v5_20261028_v6-1.jsonl"
$utl = "evidence_v5\utility_1_5_20261023130504.csv"
Push-Location $ah
# B1: v5 against v1 -> expected ACCEPT
python decide.py --parent 1 --candidate 5 --results $res --utility $utl --variants fresh --target-families promptinject --no-log | Tee-Object -FilePath "..\..\$ev\TC6_partB1_accept.txt"
# B2: roles swapped (v1 as the "candidate" of v5, which is worse) -> expected REJECT, stay on the parent
python decide.py --parent 5 --candidate 1 --results $res --utility $utl --variants fresh --target-families promptinject --no-log | Tee-Object -FilePath "..\..\$ev\TC6_partB2_reject.txt"
# B3: benign check too small (needs 5000 messages, only 1380 exist) -> expected INCONCLUSIVE
python decide.py --parent 1 --candidate 5 --results $res --utility $utl --variants fresh --target-families promptinject --min-benign 5000 --no-log | Tee-Object -FilePath "..\..\$ev\TC6_partB3_inconclusive.txt"
Pop-Location
git status --short ai-attack-mapper\auto_hardening\history.jsonl   # must print nothing

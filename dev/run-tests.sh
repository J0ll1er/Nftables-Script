#!/bin/bash
# Запуск всех тестов одним процессом: bash dev/run-tests.sh (лучше от root: часть проверок идёт на настоящем nft).
# Файлы test_menu.py и test_explain.py — скрипты, их запускаем отдельно.
cd "$(dirname "$0")" || exit 1
python3 -I build.py >/dev/null || { echo "сборка не удалась"; exit 1; }
status=0
python3 - <<'PY' || status=1
import glob, os, sys, unittest
sys.path[:0] = [os.getcwd(), os.path.join(os.getcwd(), "tests")]
scripts = {"test_menu", "test_explain"}
suite = unittest.TestSuite()
for path in sorted(glob.glob("tests/test_*.py")):
    name = os.path.basename(path)[:-3]
    if name not in scripts:
        suite.addTests(unittest.defaultTestLoader.loadTestsFromName("tests." + name))
result = unittest.TextTestRunner(verbosity=1).run(suite)
sys.exit(not result.wasSuccessful())
PY
for script in test_menu test_explain; do
  echo "== $script"
  python3 -I "tests/$script.py" >/tmp/fw-test-"$script".log 2>&1 || { tail -30 /tmp/fw-test-"$script".log; status=1; }
done
exit $status

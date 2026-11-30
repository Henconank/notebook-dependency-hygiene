#!/usr/bin/env bash
# Однокомандное воспроизведение: bash run_all.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
pip install -q -r requirements.txt
[ -d acn ] || git clone -q https://github.com/amrzv/awesome-colab-notebooks acn
git -C acn checkout -q 163c7df
mkdir -p work/raw && cd work
export PYTHONPATH="$ROOT/code"
python "$ROOT/code/s1_corpus.py"    # корпус + скачивание .ipynb
python "$ROOT/code/s2_extract.py"   # разбор команд установки
python "$ROOT/code/s3_pypi.py"      # сверка с PyPI JSON API / OSV
python "$ROOT/code/s4_stats.py"     # статистика -> work/results.json
echo "Готово: work/results.json (сравните с data/results.json)"

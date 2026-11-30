# Гигиена зависимостей в Jupyter-ноутбуках — код и данные

Дата сверки с PyPI: 27.11.2026. Корпус: каталог awesome-colab-notebooks, коммит 163c7df.

## Запуск одной командой

```
bash run_all.sh
```

Скрипт ставит зависимости, клонирует каталог на коммите 163c7df, скачивает ноутбуки и пересчитывает `work/results.json`. Бюллетени уязвимостей со временем добавляются, поэтому при запуске позже 27.11.2026 доля уязвимых версий может быть выше.

Лицензии: код — MIT (`LICENSE`), данные — CC BY 4.0 (`data/LICENSE.md`).

## Порядок запуска по шагам
1. `git clone https://github.com/amrzv/awesome-colab-notebooks ../acn && git -C ../acn checkout 163c7df`
2. `python code/s1_corpus.py` — кадр корпуса и скачивание .ipynb (raw.githubusercontent.com)
3. `python code/s2_extract.py` — разбор команд установки (parse_pip.py)
4. `python code/s3_pypi.py` — сверка с PyPI JSON API (поле vulnerabilities = OSV)
5. `python code/s4_stats.py` — доли, ДИ Уилсона, Фишер/χ², поправка Холма → results.json

Зависимости: Python 3, packaging 26.3, pandas, SciPy 1.18.1, statsmodels.
Пилот: `code/pilot.py` (80 ноутбуков, seed 1). Ручная проверка: 100 команд, seed 2026.

## Данные (обезличены)
- `data/results.json` — все числа статьи
- `data/notebooks_public.csv` — id ноутбука, категория, число команд (без имён и URL)
- `data/requirements_public.csv` — разобранные требования без исходных строк
- `data/pins_public.csv` — уникальные пары «пакет == версия» и бюллетени
- `data/manual_check_sample_public.csv` — выборка ручной проверки (владельцы репозиториев скрыты)

Имена пакетов, отсутствующих в PyPI, заменены на `[REDACTED]` и не публикуются (dual-use).

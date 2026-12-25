# Juliet: аудит и новая схема оценки (candidate, не frozen test)

## Старт на Windows

Из корня репозитория в PowerShell, в существующем Python 3.12:

```powershell
git status
git rev-parse HEAD
python -m unittest tests.test_router_contract tests.test_eval_retrieval tests.test_leakage tests.test_juliet_audit -v
python -m evals.router_contract
python -m evals.juliet_audit --seed 42 --near-threshold 0.85 --ambiguous-floor 0.80
python -m evals.check_leakage
python -m evals.check_leakage --strict-families --output evals/local_juliet/strict_smoke.json
```

Последняя команда специально должна вернуть код 2 на старых 20 примерах. Все эти проверки используют CPU и стандартную библиотеку Python, не требуют GPU, Ollama, Qdrant, скачивания весов. Записанные исходные данные, старые cases.jsonl, baseline_mvp_v1.json и leakage_report.json не изменяются. Выходы в `evals/local_juliet/` исключены из Git.

Если источник поменялся, аудит отразит новый SHA-256, Git blob и расхождения контрольных чисел. При ошибке схемы/соединения создаётся блокирующий отчёт и ненулевой exit code. Не пытайтесь обходить конфликт записей автоматически.

## Схема

`schema_version: csec-eval-v2`:

- `expected_cwe`: категория семейства, используется для группировки, **не** классификационная цель Router.
- `expected_router_cwe`: одна из пяти меток CWE или явная `unknown`; null/отсутствие — нет проверенной цели.
- `expected_decision`: проверенное решение vulnerable/false_positive.
- `annotation_status`: verified / needs_review / synthetic_contract; причина исключения отдельно.
- `query_source_function_id`: происхождение запроса; **не** список релевантных документов.
- `relevant_document_ids` / `relevant_function_ids`: отдельные qrels, только подтверждённая релевантность.

В legacy smoke отсутствуют проверенные Router-цели. `router_contract.py` создаёт отдельную **синтетическую** фикстуру, где предполагается правильность старой kind/decision, чтобы доказать логику подсчёта (10/20 → 20/20 идеальных ответов; family-only 10/20). Это не запуск Router и не ручная разметка.

Confusion matrix имеет шесть фиксированных истинных классов и отдельные колонки missing/invalid/parse_error/ambiguous_no_match; эти ошибки остаются в знаменателе размеченных кейсов. Macro-F1 использует все шесть классов, F1 отсутствующего класса = 0, при отсутствии размеченных — null. Точность и macro-F1 различны. Low confidence учитывается отдельным response state; предсказанный класс сохранён. Production Router нормализует отсутствующую/некорректную primary_cwe в unknown/no_match, поэтому без сохранённого raw_primary_cwe невозможно доказать, что no_match был именно явным unknown. Такой ответ учитывается как ambiguous_no_match, а не как гарантированно корректный unknown. Производственный Router не меняется.

Для живого graph eval (существующее окружение и сервисы):

```powershell
python -m evals.eval_graph --cases evals/cases.jsonl --results evals/local_juliet/graph.jsonl --no-mlflow
```

Результат сохранит router_result, но старые кейсы не станут от этого independent validation. Проверенные цели и legacy decision diagnostic отчётливо разделены.

## Разбиение до chunking

1. Соединение по уникальному `filename`; сверка kind/cwe/label/function_name, исходные номера строк и стабильные идентификаторы воспроизводимы независимо от порядка.
2. Первый точный function_name перед скобкой заменяется на FUNCTION только для воспроизведения диагностических 79 конфликтующих групп. Это не доказанные ошибки разметки.
3. В отдельной производной копии лексер копирует строки и комментарии без изменения. Известные Juliet-идентификаторы заменяются инъективными локальными jx_N, проверяется коллизия имени, карта замен хранится отдельно. Дополнительные символы могут ссылаться на внешние объявления, препроцессор/raw strings неподдерживаемы надёжно, подсказки в неизменённых литералах/комментариях не удаляются. Эти строки исключаются для ручной проверки, а не автоматически объявляются безопасными. Фрагменты не претендуют на компилируемость вне исходного контекста.
4. DSU объединяет полные source_file, Juliet-family, исходный идентичный текст, диагностический первый-name текст, нейтрализованный идентичный текст, function_id и все пары на пороге сходства. Мосты через исключённые строки тоже объединяют группы. Никаких чанков или переиндексации.
5. Сходство — точный Jaccard по множествам 5-токенных шинглов на raw и neutralized views. Lossless prefix/length filter лишь уменьшает число кандидатов сравнения; окончательная оценка вычисляется точно. Пары уникальных текстов (не все пары строк) с score ≥0.85 объединяются; 0.80–0.85 в очереди ручной проверки. Лексическая близость — консервативная эвристика, не семантическое доказательство. Параметры фиксируются в manifest.
6. Allocation greedily prioritizes train then validation then test class coverage, then size/class deficits relative to 70/15/15. Компоненты неделимы; тест честно может не покрыть отдельные классы при недостатке независимых компонент.

## Выходы

- train.jsonl / validation.jsonl / test.jsonl: только `id, code`, без метаданных-ответов.
- row_metadata.jsonl: исходные ID, метаданные, связь с dataset/metadata строками, split, group_id, карта алиасов, candidate_decision. Проверенные expected_router_cwe/expected_decision пока null.
- review_queue.csv: конфликтующие/исключённые кейсы первыми, затем разметка кандидатов; идентификаторы групп, причины, пустые поля reviewer, verified_family_cwe, verified_router_cwe, verified_decision, evidence, resolution.
- ambiguous_near_pairs.csv: диагностические пары 0.80–0.85, компоненты и split; проверить сначала пары между split.
- qrels_queue.csv: отдельная разметка релевантных ID для validation/test. Не подставлять source ID или похожее семейство вместо релевантного документа.
- manifest.json: хэши источников и выходов, версия, seed, конфигурация.
- audit_report.json: контрольные числа, диаграмма размеров, матрица пересечений, доля исключений по группам/источникам/классам, покрытие qrels и ограничения.
- router_contract_report.json, smoke_contract.jsonl, legacy_smoke_leakage.json: диагностические отчёты.

## Retrieval: раздельные режимы

`oracle` использует эталонную категорию, `none` не фильтрует, `predicted` требует сохранённый фактический router_result с явным cwe_filter/action для всех тех же запросов. Missing prediction не превращается в режим none. Старые with_filter/without_filter — алиасы. Без saved Router results predicted недоступен. Команды ниже запускают реальный retrieval только при установленном рабочем окружении:

```powershell
python -m evals.eval_retrieval --mode oracle --no-mlflow
python -m evals.eval_retrieval --mode none --no-mlflow
python -m evals.eval_retrieval --mode predicted --saved-router evals/local_juliet/graph.jsonl --no-mlflow
```

Не сравнивать эти legacy smoke цифры как независимое качество модели. После ручной проверки собрать отдельный набор cases v2 из code + размеченных метаданных по id. Для qrels нужен независимый query и реальные документы в выбранной коллекции. Файл qrels JSONL содержит id, relevant_document_ids и relevant_function_ids; запросы JSONL содержат id и query_source_function_id. Перед оценкой запросов проверить покрытие:

```powershell
python -m evals.check_qrels --queries evals/local_juliet/queries_verified.jsonl --qrels evals/local_juliet/qrels_verified.jsonl --index-jsonl evals/local_juliet/index_ids.jsonl
# Или явно разрешённое чтение существующих коллекций; никаких записей:
python -m evals.check_qrels --queries evals/local_juliet/queries_verified.jsonl --qrels evals/local_juliet/qrels_verified.jsonl --live-index exploits false_positives
```

Offline-список индексных ID не доказывает текущее состояние Qdrant. Live-режим только читает payload IDs существующих коллекций, не запускается в базовом аудите; он не доказывает семантическую правильность qrels или отсутствие текстовых дубликатов. В candidate-корпусе отсутствует разметка qrels, поэтому метрики retrieval недоступны. Сначала сформировать отдельный индекс на допустимом корпусе (вне рамок этой задачи).

## Что делать Насте

1. Разобрать конфликтующие группы и 2 пары между train/validation из ambiguous_near_pairs.csv. Сверить исходный код/контекст; указать evidence, а не переименовывать метки по названию функции.
2. Независимо подтвердить семейство, Router-target и decision у выбранных validation-кейсов. Не использовать непроверенные строки в оценке. Рецензент не должен исходить из результата модели.
3. Для финального теста добавить независимые семейства для CWE23/CWE78/CWE134 (в текущем candidate-наборе всего 2 связанные компоненты на соответствующий класс; они уже заняты train/validation). Цель ≥20 проверенных кейсов на каждую из пяти категорий с обоими видами примеров. Не копировать строки.
4. Отдельно разметить qrels на индексируемых документах и подтвердить реальные index IDs. Только после этого сравнивать retriever/reranker на одном и том же validation.

Подтверждённое число verified кейсов сейчас 0; нельзя честно сравнивать модели на независимо проверенной validation. Технический контур для последующей оценки готов.

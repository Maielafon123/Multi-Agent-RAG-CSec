# Подготовка фиксированного набора для независимой оценки

Этот контур строит материализованные наборы, а не только отчёт. Исходные Juliet
`data/dataset.jsonl`, `metadata_balanced.jsonl`, smoke и baseline не меняются.
Пять CWE остаются прежними: 23, 78, 134, 190, 476. До chunking фиксируется
происхождение каждой функции и её связанной группы.

## Windows (PowerShell, существующий `ml_env`)

```powershell
conda activate ml_env
python -m unittest -v tests.test_finalized_dataset tests.test_juliet_audit
python -m evals.juliet_audit --seed 42 --near-threshold 0.85 --ambiguous-floor 0.80
# Подготовьте labels.jsonl из официального NIST Juliet v1.3 согласно инструкции проверки меток.
# Передайте абсолютный или относительный путь к фактическому файлу evidence labels.
python -m evals.finalize_dataset --audit-dir evals/local_juliet --labels PATH_TO_LABELS/labels.jsonl --output-dir evals/local_finalized --seed 42 --guard-floor 0.80
python -m evals.check_qrels --queries evals/local_finalized/validation_cases.jsonl --qrels evals/local_finalized/validation_qrels.jsonl --index-jsonl evals/local_finalized/retrieval_corpus.jsonl --require-evidence --output evals/local_finalized/validation_qrels_check.json
```

Последняя команда намеренно завершается кодом 2, если положительная разметка
ещё отсутствует. Это блокирует сравнение retrieval на неподтверждённых
релевантностях. Проверка qrels не заменяет экспертную оценку. Работа
finalizer требует только стандартный Python; не меняет модели/окружение,
не подключается к Qdrant и не запускает LLM. Новый выходной каталог должен
быть пустым: существующие снимки и ручная разметка не перезаписываются.

## Файлы

- `train.jsonl`, `validation.jsonl`, `test.jsonl`: очищенные кандидатные
  строки; `*_labeled.jsonl`: отдельная подвыборка с подтверждёнными целями
  именно для очищенного фрагмента. Непроверенные цели null, их нельзя
  использовать в fine-tuning как истину. `router_labels.jsonl`,
  `decider_labels.jsonl`: отдельные метки с evidence/status.
- `retrieval_corpus.jsonl`: только очищенные документы с подтверждением
  upstream source annotation либо проверкой конкретного фрагмента.
  `corpus_status=source_annotation_verified_fragment_unconfirmed` означает,
  что это допустимый **исследовательский справочный корпус**, а не
  доказанная классификационная разметка функции. `retrieval_corpus_candidates.jsonl`
  содержит весь набор кандидатов; не индексируйте его как проверенный корпус.
- `validation_cases.jsonl`, `test_cases.jsonl`: формат существующего graph /
  retrieval eval; `query_source_document_id` и `query_source_function_id`
  явно отделены от `relevant_document_ids`, `relevant_function_ids`.
  Для нейросети используйте только `code`, НЕ filename, kind, evidence,
  label, исходное имя функции, CWE и другие provenance поля (они хранятся
  для контроля и фильтрации, а не для embedding/LLM input).
- `*_qrels.jsonl` с `query_id` также подходит для Cross-Encoder.
  Файл содержит только положительные пары с явным pair-level evidence;
  пустой файл означает *нет положительной подтверждённой разметки*, а не
  *все запросы нерелевантны*. `qrels_status` различает экспертное и
  source-evidence подтверждение. Даже при наличии положительных примеров
  qrels могут быть неполными; сравнение нужно интерпретировать соответственно.
- `qrels_review_queue.jsonl`: все запросы без qrels с 0–3 предложенными
  независимыми документами; `priority_review_queue.jsonl`: сжатая очередь
  максимум 10 запросов на класс/проверочную часть, с разнообразием групп.
  Совпадения хэшей upstream комментариев/вызовов — только приоритизация,
  не разметка. Сначала подтвердите цель запроса, затем одинаковый механизм,
  операцию, существенные условия входа и проверки у документа. Если релевантных
  документов нет, зафиксируйте отдельное решение, не подставляйте CWE либо
  исходную функцию. Автоматическое отсутствие qrels нельзя считать hard negative.
- `label_review_queue.jsonl`: не подтверждённые цели, `source_accounting.jsonl`:
  один исходный ID на каждую запись, причины исключения, дубликат/representative,
  распределение, признак попадания в корпус. Метаданные не меняются при очистке.
- `strict_four_way_assignment.jsonl`: независимый четырёхсторонний диагностический
  split; `leakage_report.json`: распределения, матрицы пересечений, доступность
  меток/qrels, ограничение покрытия и доказательства принятых решений.
  `manifest.json`: хэши каждого файла, исходников, audit и labels, seed и порог.

## Политика независимости

Компоненты audit дополняются транзитивными связями всех известных пограничных
near-дубликатов и повторным точным поиском 5-token Jaccard >= 0.80 по исходному
и очищенному коду. Разметка групп не меняет метки. Распределение происходит
целыми компонентами с детерминированным seed; SHA и матрица проверяются до
публикации результата. Порог не ослабляется ради количества классов.

Строгое 4-way разбиение предпочтительно. Если оно не покрывает все классы
и evidence-метки, рабочая кандидатная схема сохраняет независимость
train/validation/test, а индексируемый корпус является явно документированным
подмножеством train. Матрица содержит их намеренное пересечение. Запросы
validation/test не пересекаются с train/corpus по проверенным source/file,
project/family, ID, exact raw/neutral, group и near edges. Это ограниченное
доказательство по проверенным признакам, не утверждение об отсутствии
семантических утечек между произвольными датасетами.

## Подтверждение меток и qrels

`source_annotation_verified` означает совпадение исходного фрагмента с
официальной аннотацией NIST, не экспертную проверку целого очищенного
фрагмента. `automatically_verified` допустим для query targets только при
независимой проверке преобразованного кода, связанном `cleaned_neutral_hash`
и сохранённом evidence. Экспертное `verified` требует явного evidence.
Пустые target-поля не подменяются kind/CWE исходного датасета.

Для подтверждённых вручную положительных пар можно дополнительно передать
`--adjudications judgments.jsonl`. Формат каждой строки:

```json
{"query_id":"independent_query_document_id","document_id":"relevant_corpus_document_id","status":"verified","reviewer":"reviewer identity","evidence":"Verified relevant behavior and conditions (not CWE alone)."}
```

Принимаются только независимые IDs, подтверждённые цели обеих сторон,
соответствующая Scanner/Critic категория и явное evidence. Нет автоматического
присвоения по CWE, имени файла или расстоянию. Структурированное автоматическое
pair-level evidence допустимо только при независимо подтверждённых целях и
точном соответствии явного `relevance_signature` (mechanism, operation,
input_condition, guard_condition) с отдельным supporting evidence обеих строк.
Пары помечаются source-evidence, не expert. Без такого evidence qrels пусты.

Test закрепляется хэшем как **candidate snapshot**, не готовый frozen test.
Не выбирайте модель/порог на `test`. После независимого ревью целей/полных qrels
и дополнительной проверки на недостающие CWE создайте новый immutable snapshot,
сверьте manifest и только тогда употребляйте термин «frozen». Для реальной
сравнительной оценки требуется именно подтверждённая validation; source-derived
или ограниченная автоматическая подвыборка может служить лишь исследовательским
сигналом с прозрачным знаменателем.

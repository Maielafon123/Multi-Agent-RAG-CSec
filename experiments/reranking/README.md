# Изолированный Cross-Encoder: CSEC

Модуль сравнивает порядок уже извлечённого пула документов, не обращаясь к Qdrant, RAG-графу, API, эмбеддингам или рабочим коллекциям. Модуль не импортируется из рабочего кода; функция по умолчанию выключена. Обучения нет.

## Быстрый запуск (Windows, PowerShell)

Из корня репозитория в существующем Python-окружении:

```powershell
python -m unittest -v tests.test_experiment_reranking
python -m experiments.reranking --queries experiments/reranking/fixtures/queries.jsonl --qrels experiments/reranking/fixtures/qrels.jsonl --scorer fixture --fixture-scores experiments/reranking/fixtures/fixture_scores.jsonl --output rerank_fixture_report.json
```

Эти команды не требуют PyTorch, sentence-transformers, GPU, сети или весов.
Всё новое находится в `experiments/reranking/` и `tests/test_experiment_reranking.py`. Существующие требования/окружение не изменены. Не запускайте весь старый suite ради этого smoke-теста: некоторые старые проверки обращаются к LLM/сервисам.

### Настоящий CrossEncoder (опционально)

В существующем окружении сначала проверьте версии:
```powershell
python -c "from importlib.metadata import version; print('torch',version('torch')); print('sentence-transformers',version('sentence-transformers'))"
python -m experiments.reranking --queries experiments/reranking/fixtures/queries.jsonl --qrels experiments/reranking/fixtures/qrels.jsonl --scorer cross-encoder --model-id cross-encoder/ms-marco-MiniLM-L6-v2 --revision 233902d25c440f23af6f7d6e94d2946bac0bee0a --device cpu --batch-size 16 --max-length 256 --output rerank_demo_report.json
```

Если весов ещё нет в кеше, команда с моделью вернёт ненулевой exit code и сохранит диагностический JSON (fallback), ничего не скачивая. Добавьте `--allow-download` только если готовы скачать выбранную модель. Модуль не устанавливает пакеты. Не переустанавливайте PyTorch/CUDA ради этого smoke; если необходимых библиотек нет, создайте отдельное окружение, не меняя рабочее.

Модель по умолчанию: [cross-encoder/ms-marco-MiniLM-L6-v2](https://huggingface.co/cross-encoder/ms-marco-MiniLM-L6-v2), Apache-2.0, компактный шестислойный English passage-ranking cross-encoder, обученный на MS MARCO. Она выбрана для нейтрального английского примера по Python, а не из-за подтверждённого качества для C-кода, русского или домена уязвимостей. Для default model зафиксирован HEAD модели на 25.12.2026 (`233902d25c440f23af6f7d6e94d2946bac0bee0a`); для своей модели укажите immutable revision. Отчёт фиксирует запрошенную, фактическую настройку и доступный разрешённый commit hash.

При загрузке проверяются сигнатуры установленного `CrossEncoder` и `predict` (`activation_fct` в старом API или `activation_fn` в новом) и версия пакета. Используется Identity для сырых одномерных логитов, не softmax и не sigmoid. Ссылки: [Sentence Transformers API](https://www.sbert.net/docs/package_reference/cross_encoder/model.html), [исходник 3.0.0](https://github.com/huggingface/sentence-transformers/blob/v3.0.0/sentence_transformers/cross_encoder/CrossEncoder.py). Модель создаётся строго по запросу, переиспользуется; пары передаются одномоментно в `predict`, который распределяет их по явно заданному batch_size. В `max_length` входит совместный токенизированный запрос и документ вместе со специальными токенами; длинные пары обрезаются штатным токенизатором CrossEncoder (у 3.x longest-first). Обрезка может терять важный контекст документа; в независимой оценке изменяйте длину контролируемо. Многоклассовые векторы не поддерживаются и вызывают fallback, а не произвольное усреднение.

## Формат входов, API

Одна строка JSONL на запрос:
```json
{"query_id":"q01","query":"How do I sort a list without modifying the original list?","candidates":[{"document_id":"d1","text":"list.sort sorts in place.","original_rank":1,"original_score":0.92},{"document_id":"d2","text":"sorted returns a new sorted list.","original_rank":2,"original_score":0.89}]}
```
Отдельный JSONL оценки:
```json
{"query_id":"q01","relevant_document_ids":["d2"]}
```
Не передавайте разметку скореру. Код адаптера передаёт ровно пары `(query, text)` — rank, ID, исходный score, дополнительные поля и qrels не участвуют. Если тексты сохранённого пула содержат разметочные подсказки, это отдельная задача подготовки входных данных; здесь тексты не модифицируются.

```python
from experiments.reranking import rerank, CrossEncoderScorer

scorer = CrossEncoderScorer(device="cpu", batch_size=16, max_length=256)
result = rerank(query, candidates, 5, enabled=True, scorer=scorer)
print(result.status, result.fallback_reason, result.latency_ms)
print(result.candidates)
```
`RerankResult.candidates` — глубокие копии исходных документов с добавлением `rerank_score` (float или None) и `final_rank` (1-based), включая все прежние поля. Исходный score не меняется и не участвует в сортировке. Равные логиты сохраняют исходный порядок. `top_k > len(pool)` возвращает всё; 0 возвращает пустой список без scoring; отрицательный/нецелый k, дубликат ID, разрыв рангов и некорректный вход вызывают `ValueError` как ошибки контракта, а не ошибки модели.
Статусы: `disabled`, `empty_pool`, `zero_top_k`, `scored`, `fallback`.
`scorer_kind` отличает `deterministic_fixture`, `cross_encoder` и пользовательский scorer. При сбое, невалидной форме, NaN/Inf, неверном количестве или отсутствии скорера в enabled-режиме исходный порядок сохраняется, все rerank_score = None, причина указана. Модельный сбой загрузки кэшируется, чтобы не повторять неудачную загрузку для каждого запроса; создайте новый scorer для повторной попытки.

## Парная оценка

CLI всегда сравнивает два порядка одного полного пула (ограничен максимумом `--pool-size`, по умолчанию 20), метрики на первых 5:
- MRR@5 — обратный первый релевантный ранг, если он ≤5; иначе 0.
- nDCG@5 — бинарный DCG, нормированный на идеальный DCG, при количестве релевантных из всех qrels; не завышаем при недоступных релевантных.
- Recall@5 — число релевантных IDs в первых 5 / число всех IDs из qrels.
- Полный ранг первого релевантного, число и факт нахождения релевантных в полном пуле; для каждого запроса проверяются длина и множество IDs обоих порядков.
- Если разметки нет, метрики = null; явный пустой qrels-массив даёт нули, учитывается отдельно. Размеченные запросы с отсутствующим попаданием не исключаются. Qrel ID, отсутствующий в пуле, допустим; неизвестный query_id или повтор ID в qrels — ошибка входа.
- `all_labelled_operational` содержит все размеченные запросы, включая fallback, пустые пулы и нулевые попадания; `successful_labelled_only` — диагностическая подвыборка, не замена полной оценки. Отчёт указывает фактические min/max размеров пула и статусы запроса.
- Отдельно измеряются model load, warmup (один непустой пул до измерения), query latency после warmup. p50/p95 — линейная интерполяция только успешных измерений. Они включают локальную валидацию и сортировку, но не чтение JSONL, qrels или первичное извлечение из коллекции. Для неуспешной загрузки или прогрева нет утверждения о warmed latency. На 5 запросах не делайте выводов о скорости.

Для настоящей независимой выборки сохраните выдачу одного retriever до rerank, например 20 кандидатов на запрос, отдельно предоставьте проверенные qrels, и запустите:
```powershell
python -m experiments.reranking --queries saved_validation_queries.jsonl --qrels validation_qrels.jsonl --scorer cross-encoder --device cpu --pool-size 20 --validation-kind independent-validation --output cross_encoder_validation_report.json
```
Флаг independent-validation — декларация пользователя, не доказательство отсутствия утечки. Сам модуль не проверяет независимость источников/разметки. Не подгоняйте test; для выбора модели и гиперпараметров используйте validation. Не сравнивайте оценки с другой retrieval-последовательностью. Если релевантный документ не попал в исходный пул, reranker не может его восстановить. Итоговый pipeline-эффект, цена latency и выигрыш на CSEC пока требуют корректной независимой validation; тестовые fixture_scores не являются результатом модели.

Отчёт запуска и ограничения: [TEST_REPORT.md](TEST_REPORT.md).

# obs-infrastructure

Спільне для всіх сервісів OBS: секрети й сертифікати у Vault та автоматичні збірки.

## Vault

Сервіси не знають про Vault: вони, як і раніше, читають змінні середовища та PEM-файли. Vault зберігає значення, а Vault Agent поруч із сервісом розкладає їх у каталог у пам'яті.

```text
Vault ──► Vault Agent ──► /run/obs/service.env, <identity>.crt, <identity>.key, ca.crt ──► run-with-secrets.sh java -jar …
```

| Файл | Призначення |
|---|---|
| `vault/services.json` | які ідентичності та секрети має кожен сервіс |
| `vault/obsvault.py` | налаштовує Vault, створює секрети, генерує конфігурацію агента |
| `vault/run-with-secrets.sh` | запускає сервіс із розкладеними секретами |
| `vault/server.hcl` | приклад промислового сервера |

### Що отримує сервіс

- **Паролі та ключі** — з `obs/services/<сервіс>`. Спільні ключі двох сервісів — з `obs/shared/*`.
- **Сертифікати mTLS** — короткоживучі (72 години), ECDSA P-384, рівно з одним SPIFFE ID. Для кожної ідентичності окрема роль, тож отримати чужу неможливо.
- **Ключ підпису токенів Auth** — окремо, на два роки: його заміна потребує планової ротації.

Сервіс бачить лише своє. Одноразовий `secret_id` діє 10 хвилин і видаляється після використання.

### Перше налаштування

```bash
export VAULT_ADDR=https://vault.obs.internal:8200 VAULT_CACERT=vault-ca.crt VAULT_TOKEN=...
python3 vault/obsvault.py check        # чи всі змінні сервісів описані
python3 vault/obsvault.py configure    # сховища, центри сертифікації, ролі, політики
python3 vault/obsvault.py secrets      # створює відсутні секрети, наявні не змінює
python3 vault/obsvault.py agent payment --address "$VAULT_ADDR" --ca /etc/vault-ca.crt \
  --on-change 'systemctl restart obs-payment' > agent.hcl
```

`secrets` друкує, що треба внести вручну: токени Cipher, ключ APNs, секрет Entra, сертифікати зовнішнього провайдера. Наприклад, `vault kv patch obs/services/esign ESIGN_CIPHER_TOKEN=-`.

Пароль бази створюється у Vault; ту саму роль у PostgreSQL створює адміністратор бази з цим значенням.

### Перед промисловим запуском

- `configure` створює кореневий центр сертифікації всередині Vault. Для промислової роботи його ключ має бути поза Vault, в HSM банку, а у Vault — лише проміжний.
- Три вузли Vault у різних зонах, автоматичне розпечатування через HSM або KMS, резервні копії raft, увімкнений audit device.
- Vault приймає TLS 1.3 з постквантовим обміном, але не вміє **вимагати** його, на відміну від сервісів OBS.
- Після зміни сертифіката сервіс треба перезапустити: клієнти gRPC не перечитують файли. Для цього є `--on-change`.
- У Kubernetes замість AppRole краще використати автентифікацію за service account.

`python3 -m unittest test_vault` у каталозі `vault` запускає справжній Vault, перевіряє ізоляцію сервісів і стартує `obs-compliance-service` з виданими секретами. Потрібні Docker, OpenSSL 3.5+ і JDK зі стенда.

## Kafka

[`kafka/topics.json`](kafka/topics.json) описує, який сервіс пише в кожен topic і хто його читає. Принципал Kafka — `CN` сертифіката workload; Vault видає його рівно з назвою репозиторію сервісу.

```bash
python3 kafka/acls.py check      # чи всі сервіси з Kafka, групи й сертифікати описані
python3 kafka/acls.py render --bootstrap-server kafka:9093 --command-config admin.properties \
  --bank-principal CN=bank-connector > acls.sh   # команди для перегляду й запуску адміністратором
```

На брокері:

- TLS-слухач із сертифікатом на кожне ім'я з `advertised.listeners`, виданим CA, якому довіряють сервіси, і `ssl.client.auth=required`. **Відкритих слухачів для клієнтів немає.**
- `authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer`, `allow.everyone.if.no.acl.found=false`, `auto.create.topics.enable=false`.
- Сервіси приймають лише TLS 1.3 з `X25519MLKEM768`, тому JVM брокера має підтримувати цю групу.

Порядок переходу: створити topics, додати TLS-слухач поруч із наявним, застосувати ACL, перевести сервіси, потім прибрати відкритий слухач.

## Автоматичні збірки

`ci/repositories.json` перелічує, які сусідні репозиторії потрібні кожному сервісу. За ним працюють і GitHub Actions, і локальна перевірка.

```bash
python3 ci/repositories.py verify                      # усі репозиторії
python3 ci/repositories.py verify obs-payment-service  # один
python3 ci/repositories.py workflows                   # оновити .github у репозиторіях
```

Локальна перевірка копіює репозиторій і лише заявлених сусідів у чистий каталог та прибирає з кешу Maven усе з `ua.obs`. Так видно залежності, які досі працювали тільки завдяки вмісту цього комп'ютера.

Спільні workflow: [`service.yml`](.github/workflows/service.yml) для сервісів (збирання, тести, вразливості, образ) та [`interface.yml`](.github/workflows/interface.yml) для двох вебінтерфейсів. Вони запрацюють, коли в організації `OpenBankingSystem` з'являться **всі** репозиторії з кодом. Зараз у відкритому доступі немає `obs-tls`, `obs-messaging`, `obs-messaging-contract`, `obs-nbu-adapter` і `obs-onboarding-service`. Якщо репозиторії стануть приватними, клонуванню сусідів знадобиться токен із правом читання.

### Закріплені версії спільних бібліотек

Сервіси збирають `obs-tls`, `obs-messaging` та інших сусідів із їхнього коду. [`ci/pins.json`](ci/pins.json) фіксує точний коміт кожного з них. Збірка бере саме його і зупиняється, якщо коміт не записано: зміна в чужому `main` не потрапляє до сервісу без перегляду.

```bash
python3 ci/repositories.py pin                 # записати опубліковані коміти main усіх репозиторіїв
python3 ci/repositories.py pin obs-tls         # лише одного; показує посилання на зміни для перегляду
python3 ci/repositories.py clone obs-payment-service   # отримати сусідів у поточну теку так, як це робить CI
```

**Файл ще порожній:** частину бібліотек не опубліковано. Перший запуск:

1. Опублікуйте `main` усіх репозиторіїв, крім `obs-infrastructure`, і виконайте `pin`.
2. Перегляньте `ci/pins.json`, закомітьте й опублікуйте `obs-infrastructure`.
3. Виконайте `pin obs-infrastructure`, потім `workflows`: тепер `verify.yml` посилаються на точний коміт спільного workflow, а не на `main`.
4. Закомітьте `ci/pins.json` і файли `.github` у репозиторіях.

Далі повторюйте кроки 2–4 після кожної зміни спільної бібліотеки. Захистіть `main` в `obs-infrastructure` обов'язковим переглядом: цей репозиторій вирішує, який код збирають усі сервіси.

### Відомі вразливості

```bash
python3 ci/dependencies.py scan                      # усі репозиторії
python3 ci/dependencies.py scan obs-payment-service  # один
```

Перевірка порівнює бібліотеки, що потрапляють до сервісів і вебінтерфейсів, з базою [OSV](https://osv.dev). Вона працює на кожен pull request, кожну зміну `main` та щопонеділка. Надсилаються лише назви й версії відкритих пакетів.

- `CRITICAL`, `HIGH` і вразливість без оцінки зупиняють збірку. Нижчі рівні та інструменти збирання лише показуються.
- Якщо база не відповіла, перевірка не пройдена.
- Виняток додайте в [`ci/accepted-vulnerabilities.json`](ci/accepted-vulnerabilities.json): `{"id": "CVE-…", "package": "група:назва", "reason": "чому не стосується нас", "until": "РРРР-ММ-ДД"}`. Він діє не довше 90 днів.
- Пакети операційної системи в образах не перевіряються. Їх оновлює Dependabot разом із базовим образом.

`.github/dependabot.yml` у кожному репозиторії щотижня пропонує оновлення з затримкою 7 днів; виправлення безпеки приходять одразу. Для них увімкніть у налаштуваннях організації Dependabot alerts і Dependabot security updates.

### Образи та секрети

```bash
python3 ci/images.py obs-payment-service   # базові образи закріплено за digest, процес працює не від root
python3 ci/leaks.py ..                     # приватні ключі та локальні налаштування, зокрема всередині архівів
```

Обидві перевірки працюють у кожній збірці. `leaks.py` друкує лише назви файлів. Запускайте його для архіву перед тим, як комусь його передати.

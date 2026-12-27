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

## Автоматичні збірки

`ci/repositories.json` перелічує, які сусідні репозиторії потрібні кожному сервісу. За ним працюють і GitHub Actions, і локальна перевірка.

```bash
python3 ci/repositories.py verify                      # усі репозиторії
python3 ci/repositories.py verify obs-payment-service  # один
python3 ci/repositories.py workflows                   # оновити .github/workflows/verify.yml у репозиторіях
```

Локальна перевірка копіює репозиторій і лише заявлених сусідів у чистий каталог та прибирає з кешу Maven усе з `ua.obs`. Так видно залежності, які досі працювали тільки завдяки вмісту цього комп'ютера.

Спільний workflow — [`service.yml`](.github/workflows/service.yml): збирання, тести, образ. Він запрацює, коли в організації `OpenBankingSystem` з'являться **всі** репозиторії з кодом. Зараз у відкритому доступі немає `obs-tls`, `obs-messaging`, `obs-messaging-contract`, `obs-nbu-adapter` і `obs-onboarding-service`. Якщо репозиторії стануть приватними, клонуванню сусідів знадобиться токен із правом читання.

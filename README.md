# MicroPKI

## Содержание

- [Описание](#описание)
- [Sprint 1: Root CA](#sprint-1-root-ca)
- [Sprint 2: Intermediate CA и Templates](#sprint-2-intermediate-ca-и-templates)
- [Sprint 3: Database и Repository](#sprint-3-database-и-repository)
- [Структура проекта](#структура-проекта)
- [Команды CLI](#команды-cli)
- [Примеры использования](#примеры-использования)

---
# Описание
MicroPKI — это учебная реализация инфраструктуры открытых ключей (PKI), демонстрирующая основные концепции:
- Создание иерархии центров сертификации (Root CA → Intermediate CA)
- Выпуск сертификатов для разных целей (server, client, code_signing)
- Хранение и управление сертификатами в SQLite базе данных
- HTTP репозиторий для публикации сертификатов
---

### Архитектура
```text
Root CA (Корневой центр)
│
└── подписывает
│
Intermediate CA (Промежуточный центр)
│
└── подписывает
│
End-Entity Certificates
├── Server Certificate (HTTPS/TLS)
├── Client Certificate (Аутентификация)
└── Code Signing Certificate (Подпись кода)
```


---

### Требования

| Компонент | Версия |
|-----------|--------|
| Python | 3.8 или выше |
| cryptography | 41.0.0 или выше |
| SQLite | Встроен в Python |

---

### Установка

```bash
py -m pip install cryptography
```
# Sprint 1: Root CA
Создание корневого удостоверяющего центра.

### Команда
```bash
py -m micropki.cli ca init --subject "/CN=My Root CA" --passphrase-file ca.pass
```
---
### Параметры
| Параметр |	Описание |	По умолчанию|
|-----------|------------|--------------|
| --subject |	Distinguished Name (обязательный) |	- |
| --passphrase-file |	Файл с паролем (обязательный) |	- |
| --key-type |	rsa или ecc |	rsa |
| --key-size |	Размер ключа |	4096
| --out-dir |	Директория для сохранения |	./pki |
| --validity-days |	Срок действия в днях |	3650 |
| --force |	Перезаписать существующие файлы |	- |
| --db-path |	Путь к базе данных |	./pki/micropki.db |
---

### Результат

```text
pki/
├── private/ca.key.pem      # Зашифрованный приватный ключ
├── certs/ca.cert.pem       # Самоподписанный сертификат
└── policy.txt              # Политика CA
```

# Sprint 2: Intermediate CA и Templates
Создание промежуточного CA и выпуск сертификатов по шаблонам.

## 1. Создание Intermediate CA
```bash
py -m micropki.cli ca issue-intermediate \
    --root-cert pki/certs/ca.cert.pem \
    --root-key pki/private/ca.key.pem \
    --root-pass-file ca.pass \
    --subject "CN=Intermediate CA" \
    --passphrase-file ca.pass
```
## 2. Шаблоны сертификатов
 
---

| Тип |	Key Usage |	Extended Key Usage |	SAN требования |
|-----|-----------|--------------------|-------------------|
| server |	digitalSignature, keyEncipherment |	serverAuth |	DNS или IP обязателен |
| client | 	digitalSignature, keyAgreement |	clientAuth |	Email опционально |
| code_signing |	digitalSignature |	codeSigning |	Не требуется| 
---

## 3. Выпуск Server Certificate
```bash
py -m micropki.cli ca issue-cert \
    --ca-cert pki/certs/intermediate.cert.pem \
    --ca-key pki/private/intermediate.key.pem \
    --ca-pass-file ca.pass \
    --template server \
    --subject "CN=example.com" \
    --san dns:example.com \
    --san dns:www.example.com
```
## 4. Выпуск Client Certificate
```bash
py -m micropki.cli ca issue-cert \
    --ca-cert pki/certs/intermediate.cert.pem \
    --ca-key pki/private/intermediate.key.pem \
    --ca-pass-file ca.pass \
    --template client \
    --subject "CN=Alice,EMAIL=alice@example.com" \
    --san email:alice@example.com
```
## 5. Выпуск Code Signing Certificate
```bash
py -m micropki.cli ca issue-cert \
    --ca-cert pki/certs/intermediate.cert.pem \
    --ca-key pki/private/intermediate.key.pem \
    --ca-pass-file ca.pass \
    --template code_signing \
    --subject "CN=Code Signer"
```

# Sprint 3: Database и Repository
Хранение сертификатов в SQLite и HTTP репозиторий.

## 1. Инициализация базы данных
```bash
py -m micropki.cli db init --db-path ./pki/micropki.db
```
## 2. Просмотр сертификатов
### Табличный формат
```bash****
py -m micropki.cli ca list-certs --db-path ./pki/micropki.db
```
JSON формат
```bash
py -m micropki.cli ca list-certs --format json --db-path ./pki/micropki.db
```
### CSV формат
```bash
py -m micropki.cli ca list-certs --format csv --db-path ./pki/micropki.db
```
### Фильтр по статусу
```bash
py -m micropki.cli ca list-certs --status valid --db-path ./pki/micropki.db
```
## 3. Просмотр конкретного сертификата
### Текстовый формат
```bash
py -m micropki.cli ca show-cert <serial> --db-path ./pki/micropki.db
```
### PEM формат
```bash
py -m micropki.cli ca show-cert <serial> --format pem --db-path ./pki/micropki.db
```
### SON формат
```bash
py -m micropki.cli ca show-cert <serial> --format json --db-path ./pki/micropki.db
```

## 4. Запуск HTTP репозитория
```bash
py -m micropki.cli repo serve \
    --host 127.0.0.1 \
    --port 8080 \
    --db-path ./pki/micropki.db \
    --cert-dir ./pki/certs
```
# Структура проекта
```text
micropki/
├── __init__.py          # Версия пакета
├── ca.py                # CA операции
├── certificates.py      # X.509 операции
├── cli.py               # Командная строка
├── crypto_utils.py      # Криптографические утилиты
├── database.py          # SQLite операции
├── logger.py            # Логирование
├── repository.py        # HTTP сервер
├── san_utils.py         # SAN парсинг
├── serial.py            # Генерация серийных номеров
└── templates.py         # Шаблоны сертификатов

pki/
├── private/
│   ├── ca.key.pem
│   └── intermediate.key.pem
├── certs/
│   ├── ca.cert.pem
│   ├── intermediate.cert.pem
│   ├── example.com.cert.pem
│   ├── example.com.key.pem
│   ├── Alice.cert.pem
│   └── Code_Signer.cert.pem
├── micropki.db
└── policy.txt
```

## Примеры запросов
```bash
curl http://localhost:8080/ca/root
curl http://localhost:8080/ca/intermediate
curl http://localhost:8080/certificate/69c5454cba81e68a
curl http://localhost:8080/health
```

# Команды CLI
Database
---
| Команда                   |	Описание |
|---------------------------|----------|
| db init --db-path <path>  |	Инициализация базы данных |
---
CA Operations
---
|Команда| 	Описание                |
|-------|--------------------------|
|ca init| 	Создание Root CA        |
|ca issue-intermediate	| Создание Intermediate CA |
|ca issue-cert	Выпуск | сертификата по шаблону   |
|ca list-certs	Список| сертификатов             |
|ca show-cert <serial>	| Просмотр сертификата     |
---

Repository
---
| Команда	| Описание            |
|-----------|---------------------|
|  repo serve	| Запуск HTTP сервера |
---


## Примеры использования

### Полный сценарий

### 1. Создать пароль
```bash
echo "secret123" > ca.pass
````
### 2. Инициализировать базу данных
```bash
py -m micropki.cli db init --db-path ./pki/micropki.db
````
### 3. Создать Root CA
```bash
py -m micropki.cli ca init \
    --subject "/CN=My Company Root CA" \
    --passphrase-file ca.pass \
    --db-path ./pki/micropki.db
````
### 4. Создать Intermediate CA
```bash
py -m micropki.cli ca issue-intermediate \
    --root-cert pki/certs/ca.cert.pem \
    --root-key pki/private/ca.key.pem \
    --root-pass-file ca.pass \
    --subject "CN=Issuing CA" \
    --passphrase-file ca.pass \
    --db-path ./pki/micropki.db
```
### 5. Выпустить сертификат для веб-сервера
```bash
py -m micropki.cli ca issue-cert \
    --ca-cert pki/certs/intermediate.cert.pem \
    --ca-key pki/private/intermediate.key.pem \
    --ca-pass-file ca.pass \
    --template server \
    --subject "CN=mysite.com" \
    --san dns:mysite.com \
    --san dns:www.mysite.com \
    --db-path ./pki/micropki.db
```
### 6. Просмотреть все сертификаты
```bash
py -m micropki.cli ca list-certs --db-path ./pki/micropki.db
```
### 7. Запустить HTTP репозиторий
```bash
py -m micropki.cli repo serve \
    --host 0.0.0.0 \
    --port 8080 \
    --db-path ./pki/micropki.db \
    --cert-dir ./pki/certs
```

## Структура базы данных
```sql
CREATE TABLE certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    serial_hex TEXT UNIQUE NOT NULL,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    cert_pem TEXT NOT NULL,
    status TEXT NOT NULL,
    revocation_reason TEXT,
    revocation_date TEXT,
    created_at TEXT NOT NULL);
```




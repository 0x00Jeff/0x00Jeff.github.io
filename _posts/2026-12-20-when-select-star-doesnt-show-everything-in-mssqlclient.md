---
title: "When SELECT * doesn't show everything in mssqlclient.py"
categories: [Notes, MSSQL]
tags: [research, impacket, mssql, tds, tds8, mssqlclient]
render_with_liquid: false
---

## intro

quick one about impacket's `mssqlclient.py` against a SQL Server 2022 box running strict TLS (TDS 8.0). this one is niche: it only shows up on the TDS 8.0 strict-encryption path, never on a normal connection. but on a box like that, `SELECT *` on a normal-looking table can come back with no rows and no error, so it reads like an empty table when it isn't. here's why that happens and the two parser cases behind it.

everything below was run against a real SQL Server 2022 instance in my lab over TDS 8.0.

## the demo tables

i'm using four small tables for the examples: two account tables, `app_users` and `legacy_accounts`, each with usernames and NT hashes, and two tables that exist only to carry one temporal column, `shifts` (a `time` column) and `audit_log` (a `datetimeoffset` column).

here's a quick visualization of what's in them:

<details markdown="1">
<summary>show the four tables</summary>

`app_users`:

| id | username | nt_hash | role | created_at |
|----|----------|---------|------|------------|
| 1 | admin | `3dbde697...12283678` | sysadmin | 2026-12-08 00:00:00 |
| 2 | svc_backup | `72f0eefc...31cf2c9c` | backup_operator | 2026-12-10 10:15:00 |
| 3 | dbadmin | `e19ccf75...f13cef42` | db_owner | 2026-12-27 00:00:00 |

`shifts`:

| id | label | shift_start |
|----|-------|-------------|
| 1 | nightly_backup | 04:20:00 |
| 2 | cleanup | 06:09:00 |
| 3 | report_gen | 10:15:00 |

`audit_log`:

| id | action | occurred_at |
|----|--------|-------------|
| 1 | login | 2026-12-08 00:00:00 +00:00 |
| 2 | export | 2026-12-10 10:15:00 +00:00 |
| 3 | logout | 2026-12-27 00:00:00 +00:00 |

`legacy_accounts`:

| id | username | nt_hash | pw_set_date |
|----|----------|---------|-------------|
| 1 | ghost | `cf3a5525...23ed5c58` | 0001-01-01 |
| 2 | oldadmin | `3dbde697...12283678` | 2026-12-08 |

</details>

and here's the schema if you want to add them to your own lab and check any of this yourself:

<details markdown="1">
<summary>show the schema</summary>

```sql
CREATE TABLE dbo.app_users (
  id int NOT NULL, username varchar(32) NOT NULL, nt_hash char(32) NOT NULL,
  role varchar(24) NOT NULL, created_at datetime2 NOT NULL);
INSERT INTO dbo.app_users VALUES
 (1,'admin',     '3dbde697d71690a769204beb12283678','sysadmin',       '2026-12-08 00:00:00'),
 (2,'svc_backup','72f0eefcc213ea8f350773b831cf2c9c','backup_operator','2026-12-10 10:15:00'),
 (3,'dbadmin',   'e19ccf75ee54e06b06a5907af13cef42','db_owner',       '2026-12-27 00:00:00');

CREATE TABLE dbo.shifts (id int NOT NULL, label varchar(24) NOT NULL, shift_start time NOT NULL);
INSERT INTO dbo.shifts VALUES
 (1,'nightly_backup','04:20:00'),(2,'cleanup','06:09:00'),(3,'report_gen','10:15:00');

CREATE TABLE dbo.audit_log (id int NOT NULL, action varchar(24) NOT NULL, occurred_at datetimeoffset NOT NULL);
INSERT INTO dbo.audit_log VALUES
 (1,'login', '2026-12-08 00:00:00 +00:00'),
 (2,'export','2026-12-10 10:15:00 +00:00'),
 (3,'logout','2026-12-27 00:00:00 +00:00');

CREATE TABLE dbo.legacy_accounts (
  id int NOT NULL, username varchar(32) NOT NULL, nt_hash char(32) NOT NULL, pw_set_date date NOT NULL);
INSERT INTO dbo.legacy_accounts VALUES
 (1,'ghost',   'cf3a5525ee9414229e66279623ed5c58','0001-01-01'),
 (2,'oldadmin','3dbde697d71690a769204beb12283678','2026-12-08');
```

</details>

## the bug

connect to `app_users` and select everything:

```
SQL> SELECT * FROM pentest.dbo.app_users
SQL>
```

no rows, no error. count it and the rows are clearly there:

```
SQL> SELECT COUNT(*) AS n FROM pentest.dbo.app_users
n
-
3
```

three rows, and `SELECT *` returned none of them.

## background

two things set up the failure: how impacket turns a row off the wire into values, and why you only hit it on the strict-TLS path.

### how mssqlclient reads a result set

a TDS query response is a stream of tokens. two of them matter here: `COLMETADATA`, which lists the result columns and their types, and `ROW`, one per row of data. impacket keeps the column list in `self.colMeta`, and for every `ROW` token it calls `parseRow`.

`parseRow` walks the columns in order and decodes each one off the wire according to its type. it's a long chain of per-type branches, and it opens with a note from the devs:

```python
def parseRow(self, token, tuplemode=False):
    # TODO: This REALLY needs to be improved. Right now we don't support correctly all the data types
    # help would be appreciated ;)
```

so every column gets matched against the branches by its type. for a type it supports the branch just reads the bytes and moves on, like `int`:

```python
elif _type == TDS_INT4TYPE:
    value = struct.unpack("<l", data[:4])[0]
    data = data[4:]
```

there are branches for most of the common types: the integer and bit types, `decimal` / `numeric`, `money`, floats, `uniqueidentifier`, the `char` / `varchar` / `nvarchar` / `text` family, binary, and the older datetime types plus `date`. if a column's type isn't one of them, execution falls through to the final `else`:

```python
else:
    raise Exception("ParseROW: Unsupported data type: 0%x" % _type)
```

when `parseRow` raises, it travels up to the shell's `default` handler, which wraps each query in a try/except (`mssqlshell.py`):

```python
def default(self, line):
    try:
        self.sql_query(line)
        self.print_replies()
        self.sql.printRows()
    except:
        pass
```

`sql_query` is where the reply gets parsed, so the raise jumps straight to `except: pass`. `printRows()` never runs and you get a blank prompt, not even an error. and since it fires mid-parse, before any row prints, it drops every row in the table, not just the bad one.

### why it only shows up on strict TLS

the trigger is the TDS version impacket announces at login. SQL Server encodes `date` / `time` / `datetime2` / `datetimeoffset` differently depending on it:

- on a normal connection impacket logs in as TDS 7.1, which predates these types, so the server sends them as strings and impacket reads them fine.
- the TDS 8.0 path logs in as TDS 7.4, and TDS 8.0 is what strict encryption forces. now the server sends the native binary form, and the row parser has no branch for it.

## root cause

the columns that break fall into two cases: a group the parser has no code for at all, and one specific date value that breaks the date math.

### group 1: datetime2, time, datetimeoffset

none of these three has a branch in `parseRow`, so they hit that same `else` and raise. this is about the column type, not any particular value. the shell swallows that exception, so i ran the same query through impacket's `tds` directly and printed it myself instead of letting it get discarded:

<details markdown="1">
<summary>the few lines i used to surface the exception</summary>

```python
from impacket import tds

m = tds.MSSQL("10.0.0.10", 1433)
m.connect()
m.login("pentest", "sa", "123")   # strict TLS negotiates TDS 8.0 here

try:
    m.sql_query("SELECT created_at FROM pentest.dbo.app_users WHERE id = 1")
except Exception as e:
    print(f"{type(e).__name__}: {e}")
```

</details>

for `datetime2` (`app_users.created_at`) that prints:

```
Exception: ParseROW: Unsupported data type: 02a
```

`0x2a` is `datetime2`. that is what blanked the `SELECT *` at the top: it raised on the first row. the `time` column in `shifts` does the same:

```
SQL> SELECT * FROM pentest.dbo.shifts
SQL>
```
```
Exception: ParseROW: Unsupported data type: 029
```

and `datetimeoffset` in `audit_log`:

```
SQL> SELECT * FROM pentest.dbo.audit_log
SQL>
```
```
Exception: ParseROW: Unsupported data type: 02b
```

of the three, `datetime2` is the one you'll actually run into. it's the default timestamp type for modern schemas, and EF Core maps `DateTime` to it, so most `created_at` / `last_login` columns in a .NET app are `datetime2`. that makes a plain `SELECT *` on an ordinary table enough to hit it.

### group 2: date = 0001-01-01

`date` does have a handler, so most dates come back. the conversion is this line:

```python
# SQL DATE is days since 0001-01-01, not Unix epoch.
value = datetime.date.fromordinal(dateValue)
```

SQL sends a `date` as the number of days since `0001-01-01`, and that first day is `0`. python's `fromordinal` starts at `1`, so `fromordinal(0)` is out of range:

```
ValueError: ordinal must be >= 1
```

so a row holding `0001-01-01` raises, and `0001-01-01` is a common placeholder in old or migrated data. my `legacy_accounts` table has one such row (`ghost`):

```
SQL> SELECT COUNT(*) AS n FROM pentest.dbo.legacy_accounts
n
-
2
SQL> SELECT * FROM pentest.dbo.legacy_accounts
SQL>
```

two rows, zero shown. since the abort takes the whole result, the good row disappears along with the poisoned one. exclude the `0001-01-01` row and it comes back:

```
SQL> SELECT * FROM pentest.dbo.legacy_accounts WHERE pw_set_date <> '0001-01-01'
id   username                            nt_hash   pw_set_date
--   --------   --------------------------------   -----------
 2   oldadmin   3dbde697d71690a769204beb12283678    2026-12-07
```

the missing `+1` has a quieter effect too: every date comes back shifted one day early. i inserted `2026-12-08` in the row above and it returned as `2026-12-07`. the row still comes back, so it's a wrong value rather than a dropped one, which makes it less serious than the crash.

## pulling the data out anyway

on a real target you don't have the schema, and `mssqlclient` has no describe command, so first you need to see which columns a table has and which ones are temporal. `INFORMATION_SCHEMA.COLUMNS` returns that as plain text and ints, so it parses fine even on a table whose `SELECT *` crashes:

```
SQL> SELECT COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'app_users' ORDER BY ORDINAL_POSITION
COLUMN_NAME   DATA_TYPE
-----------   ---------
id            int
username      varchar
nt_hash       char
role          varchar
created_at    datetime2
```

now you know `created_at` is the `datetime2` that's blowing up the row. name the columns and leave the temporal ones out, or cast them to text so impacket receives a string:

```sql
-- skip the temporal columns
SELECT id, username, nt_hash, role FROM pentest.dbo.app_users;

-- or convert them to text
SELECT id, username, role, CONVERT(varchar(19), created_at, 120) AS created_at
FROM pentest.dbo.app_users;
```

the first one against the "empty" table:

```
SQL> SELECT id,username,nt_hash,role FROM pentest.dbo.app_users
id   username                              nt_hash   role
--   ----------   --------------------------------   ---------------
 1   admin        3dbde697d71690a769204beb12283678   sysadmin
 2   svc_backup   72f0eefcc213ea8f350773b831cf2c9c   backup_operator
 3   dbadmin      e19ccf75ee54e06b06a5907af13cef42   db_owner
```

same three rows, hashes included.

## the fix

there's an open PR (#2327) that adds row handlers for `time`, `datetime2` and `datetimeoffset`, which covers group 1. it leaves the `date` path as is, so the `0001-01-01` case in group 2 is unchanged.

for group 2 i've opened a [PR](https://github.com/fortra/impacket/pull/2423) that adds the missing `+1`, but if you need it before it gets merged you can apply the [following patch](https://patch-diff.githubusercontent.com/raw/fortra/impacket/pull/2423.patch) to your local impacket.

## wrap

on a strict-TLS SQL Server, an empty `SELECT *` from `mssqlclient` isn't a reliable sign of an empty table. count the rows, name the columns you want, and cast the temporal ones, and the data shows up.

tested against Microsoft SQL Server 2022 RTM (16.0.1000) over TDS 8.0, impacket `v0.14.0.dev0+20261111`.

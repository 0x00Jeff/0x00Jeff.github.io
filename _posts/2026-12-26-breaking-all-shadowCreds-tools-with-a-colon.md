---
title: "Breaking all python Shadow creds tools with a .. colon?"
categories: [Notes, ADCS]
tags: [research, ADCS, AD, ShadowCredentials, msDS-KeyCredentialLink, DN-With-Binary, DNBinary, RFC4514, parsing-bug, bloodyAD, certipy, nxc, netexec, pywhisker, Whisker, DSInternals, pydsinternals, PKINIT]
render_with_liquid: false
---

another one in the series. this one is niche and kind of funny, with almost no real world usage, but im including it anyway

it reminds me of my uni days grading classmates projets where I have to check if they implemented their parsing right, it's also the kind of thing you'd find in an annoying hackthebox machine where the author have found a silly bug that break some tools, implemented the bug in a box, then quietly pushed a fix later, so instead of learning anything you having to end up OSINT the author to solve the machine

as usual, i'm not here to explain what a shadow credentials attack is, there are better writeups for that. this is about how a single colon in a user's DN breaks shadow credential handling across linux tooling, starting with bloodyAD.

i moved onto bloodyAD after a run of impacket and certipy bugs (i still have a couple of certipy posts left, but the author went quiet on github, so there's not much point sending more PRs there). i wanted to see how it reads and modifies `msDS-KeyCredentialLink`, and after following the code a bit i found they roll their own parser.

## the parser

i followed the code that reads and writes `msDS-KeyCredentialLink`, the `get object` path and the `remove shadowCredentials` path, and both lead into the same little helper. that's where i stumbled onto this class:

```python
# bloodyAD/formatters/common.py
class DNBinary:
    """
    Object(DN-Binary) - adschema
    """
    def __init__(self, data=None):
        if not data:
            return
        data = data.decode("utf-8").split(":")
        if len(data) != 4 or data[0] != "B":
            raise TypeError("can't convert str to DN-Binary")
        self.count = int(data[1])
        self.binary_value = data[2]
        self.value = binascii.unhexlify(self.binary_value)
        self.dn = data[3]
```

a quick word on the format it's parsing. `msDS-KeyCredentialLink` isn't stored as plain binary. AD uses an attribute syntax called `DN-With-Binary` (Object(DN-Binary), OID 1.2.840.113556.1.4.903), and every value is a single string shaped like this:

```python
B:<count>:<hexblob>:<DN>
```

four colon-separated fields: the tag `B`, the byte count, the hex-encoded blob (the actual key material), and finally the DN of the object the value is attached to. so the class above just splits on :, checks it got 4 parts and a leading B, unhexlifies field 3, and keeps field 4 as the DN.

now the funny thing is that [section 2.4 of the RFC](https://www.rfc-editor.org/rfc/rfc4514#section-2.4) says that the DN can have colons inside so what happened if i created an account with a colon in its DN?

theory wise `len(data)` would return 5 instead of 4 in the previous code an exception would be raised, depending on how the diff cases (add/get/delete all/delete a specific key) uses this class, for this I created an account called svctest with the CN `svc:test`, and I added a key credentials to it, then parsed it and removed it, it looks something like the following

## bloodyAD

adding the user
```powershell
New-ADUser -Name "svc:test" -SamAccountName svctest -AccountPassword (ConvertTo-SecureString "P@ssw0rd123!" -AsPlainText -Force) -Enabled $true
```

adding a shadow creds to the user
```bash
$ bloodyAD --host $IP -d $DOM -u administrator -p $ADMIN_PASS add shadowCredentials svctest
[+] KeyCredential generated with following sha256 of RSA key: 1ff0c3deccec68dd46adff7edc4ec3c3619c6acf94a26b280aa0f46294037b8b
[+] TGT stored in ccache file svctest_q4.ccache

NT: 7dfa0531d73101ca080c7379a9bff1c7
```

parsing the shadow creds (wrong output)
```bash
$ bloodyAD --host $IP -d $DOM -u administrator -p $ADMIN_PASS get object svctest --attr msDS-KeyCredentialLink

distinguishedName: CN=svc:test,CN=Users,DC=mylab,DC=local
msDS-KeyCredentialLink: B:790:000200002000011FF0C3DECCEC68DD46ADFF7EDC4EC3C3619C6ACF94A26B280AA0F46294037B8B20000264D2F02B515D8EF304EE4FAEDAF7F787BD3A501EF8781220B24E86DB2B725BA51B0103525341310008000003000000000100000000000000000000010001E020DA1B6CFE9D1BB78E4BA7574137449EF5324226417D28537AE58113A39E933B019E695E9CFA522D534E38DE3FBC14F150FFB95BEF5DD058C836CA2593C25EB6D2A0D103B70B9F0BCCEFED6677CB78772BC3D2F5140EA4A1E0386D8E7393BAE8DAF3CB5E02560C9166D8439D5C0D0C718F0142F818C87CB9F6329EDA83EFC202E9723E2D49E13BF5FE743209C75F2BBF583245435FA824C72EFACFFBBAA70D1816E067F89E0A5719DDCD33019C01D8FF0D46019F1167AE8055F294DA87BED522121DEF549DEA41EDB3E318377D992A63F54D1BBC05741F27E4EE36BE1F021B142957544A18D7FFB3318D586AE373F8F0FA3812DBBEF4B21AB5E51925112C6701000401010005000200070102080008E17FE6E27795DD01080009806FE85F9763DF08:CN=svc:test,CN=Users,DC=mylab,DC=local
```

removing the shadow creds (crashes)
```bash
$ bloodyAD --host $IP -d $DOM -u administrator -p $ADMIN_PASS remove shadowCredentials svctest
Traceback (most recent call last):
  File "/home/jeff/venv/bin/bloodyAD", line 6, in <module>
    sys.exit(main())
             ~~~~^^
  File "/home/jeff/venv/lib/python3.14/site-packages/bloodyAD/main.py", line 342, in main
    asyncio.run(amain())
    ~~~~~~~~~~~^^^^^^^^^
  File "/usr/lib/python3.14/asyncio/runners.py", line 205, in run
    return runner.run(main)
           ~~~~~~~~~~^^^^^^
  File "/usr/lib/python3.14/asyncio/runners.py", line 128, in run
    return self._loop.run_until_complete(task)
           ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~^^^^^^
  File "/usr/lib/python3.14/asyncio/base_events.py", line 720, in run_until_complete
    return future.result()
           ~~~~~~~~~~~~~^^
  File "/home/jeff/venv/lib/python3.14/site-packages/bloodyAD/main.py", line 272, in amain
    output = await result
             ^^^^^^^^^^^^
  File "/home/jeff/venv/lib/python3.14/site-packages/bloodyAD/cli_modules/remove.py", line 262, in shadowCredentials
    key_raw = common.DNBinary(keyCred).value
              ~~~~~~~~~~~~~~~^^^^^^^^^
  File "/home/jeff/venv/lib/python3.14/site-packages/bloodyAD/formatters/common.py", line 14, in __init__
    raise TypeError("can't convert str to DN-Binary")
TypeError: can't convert str to DN-Binary
```

trying to remove the shadow creds straight up crashed bloodyAD, while parsing it give a slightly weird output, for a "normal" account, the blob should be parsed into seperate fields like the following
```bash
$ bloodyAD --host $IP -d $DOM -u administrator -p $ADMIN_PASS get object svcnormal --attr msDS-KeyCredentialLink

distinguishedName: CN=svcnormal,CN=Users,DC=mylab,DC=local
msDS-KeyCredentialLink.KeyID: 4a6ab82074b222aaa4dc4e6994b0aed4a1d6902780c26470ae061b0e88f5ab91
msDS-KeyCredentialLink.KeyHash: 98de697497a7eb4cade84a73d1167d7754f15247168848f69f397a856d46b685
msDS-KeyCredentialLink.KeyMaterial: 525341310008000003000000000100000000000000000000010001c353a067b7371002ffbf2732b56ac269f0c16a3f97405d30af8747077314bfafa303ad7aecff4f840c9cd0cb6d9b297c1d197916c739b84406b82a19700c4d66d180abbc75683625da35197b83d0b4ba4fa48a86763b1ec1fb55f8e84e1a1802a1d6be2826198f49b93fcf402d52c598cc2aa9ae1907eaa3187ff537d6157b029639fe5a036a460b9f59119062e66831343c2dba4acc7edd80beae3329b32e849eb0043854aa5444dfe72f9075c241d33a1ad7562f434a622bde05a6660ce75013efbf265c3d426db90048895cbed520f5566d1caff27266a9cc2701c92fca6fb79ed968704ecd89c27f9aa7f81cdd9e86458c3d1924cd4fa6f3f9e95f9de65b
msDS-KeyCredentialLink.KeyUsage: 01
msDS-KeyCredentialLink.KeySource: 00
msDS-KeyCredentialLink.CustomKeyInformation: 0102
msDS-KeyCredentialLink.KeyApproximateLastLogonTimeStamp: f0660e2c7895dd01
msDS-KeyCredentialLink.KeyCreationTime: 002015a99763df08
```

## the other tools

okay weird find, but this is probably specific to bloodyAD, right? nope. it's the same story across the linux toolchain.

### nxc

nxc can't even show the blob lol
```
$ nxc ldap $IP -u administrator -p $ADMIN_PASS -d $DOM -M shadow-creds -o action=list target=svctest
LDAP        192.168.69.70   389    DC2              [*] Windows Server 2022 Build 20348 (name:DC2) (domain:mylab.local) (signing:None) (channel binding:Never)
LDAP        192.168.69.70   389    DC2              [+] mylab.local\administrator:$ADMIN_PASS (Pwn3d!)
SHADOW-C... 192.168.69.70   389    DC2              [-] Could not parse an existing KeyCredential: rawDNWithBinary should have exactly four parts separated by colons (:).
SHADOW-C... 192.168.69.70   389    DC2              [*] No KeyCredentials found on svctest
```

### certipy

```bash
$ certipy shadow list -account svctest -u administrator@$DOM -p $ADMIN_PASS -dc-ip $IP
Certipy v5.1.0 - by Oliver Lyak (ly4k)

[*] Targeting user 'svctest'
[*] Listing Key Credentials for 'svctest'
[-] Use -debug to print a stacktrace
[-] Failed to process Key Credential binary: Invalid DNWithBinary format: expected 4 parts but got 5
[*] DeviceID: Unknown | Creation Time (UTC): Unknown
```

### pywhisker
```
$ pywhisker -d $DOM -u administrator -p $ADMIN_PASS --dc-ip $IP --target svctest --action list
[*] Searching for the target account
[*] Target user found: CN=svc:test,CN=Users,DC=mylab,DC=local
[*] Listing devices for svctest
[-] Failed to parse keyCredential, error: rawDNWithBinary should have exactly four parts separated by colons (:)., raw keyCredential:
B:790:000200002000011FF0C3DECCEC68DD46ADFF7EDC4EC3C3619C6ACF94A26B280AA0F46294037B8B20000264D2F02B515D8EF304EE4FAEDAF7F787BD3A501EF8781220B24E86DB2B725BA51B0103525341310008000003000000000100000000000000000000010
001E020DA1B6CFE9D1BB78E4BA7574137449EF5324226417D28537AE58113A39E933B019E695E9CFA522D534E38DE3FBC14F150FFB95BEF5DD058C836CA2593C25EB6D2A0D103B70B9F0BCCEFED6677CB78772BC3D2F5140EA4A1E0386D8E7393BAE8DAF3CB5E02560C
9166D8439D5C0D0C718F0142F818C87CB9F6329EDA83EFC202E9723E2D49E13BF5FE743209C75F2BBF583245435FA824C72EFACFFBBAA70D1816E067F89E0A5719DDCD33019C01D8FF0D46019F1167AE8055F294DA87BED522121DEF549DEA41EDB3E318377D992A63F
54D1BBC05741F27E4EE36BE1F021B142957544A18D7FFB3318D586AE373F8F0FA3812DBBEF4B21AB5E51925112C6701000401010005000200070102080008E17FE6E27795DD01080009806FE85F9763DF08:CN=svc:test,CN=Users,DC=mylab,DC=local
```

anyway you get it, this breaks most linux tool, we don't have to dive in the source to know why, but probably all these tools expect the same default case when listing keys

## it's not just listing

listing isn't the only thing that has to parse the existing keys. deleting a specific key does too, the tool has to read every keyCredential, find the one matching the device/key id you asked for, keep the rest, and write them back. so the same parser runs, and crashes

bloodyAD is the loud one. its `remove shadowCredentials` reparses every entry before it even looks at which key you wanted:

```python
# bloodyAD/cli_modules/remove.py
for keyCred in keyCreds:
    key_raw = common.DNBinary(keyCred).value   # parses every key -> crash
    key_blob = cryptography.KEYCREDENTIALLINK_BLOB(key_raw)
    if key and key_blob.getKeyID() != binascii.unhexlify(key):
        newKeyCreds.append(keyCred.decode())
```

so it crashes whether you remove all keys or just one, the reparse happens first either way, and there's no try/except around it.

the other tools don't crash on a targeted delete, they just quietly fail: the parse throws, they catch it, they never find the id you gave, and they remove nothing. the key stays and you get no error worth noticing.

the one operation that survives everywhere (except bloodyAD) is `clear all`, because wiping the whole attribute doesn't need to parse anything, it just writes an empty value.

so the full picture:

| tool | list / get | remove specific key | clear all |
|---|---|---|---|
| bloodyAD | raw blob | crash | crash |
| certipy | fields blank (`Unknown`) | errors, removes nothing | works |
| pywhisker | error + raw blob | errors, removes nothing | works |
| nxc | error, "No KeyCredentials found" | errors, removes nothing | works |

## what about windows?

so the python tooling is wrecked by this. out of curiosity i moved the same account over to windows and tried the native tools.

Whisker (the original C# tool) parses the colon DN without blinking:

```
PS C:\> .\Whisker.exe list /target:svctest
[*] Searching for the target account
[*] Target user found: CN=svc:test,CN=Users,DC=mylab,DC=local
[*] Listing deviced for svctest:
    DeviceID: bd1ca139-238d-8f45-9dc3-6906cf82e106 | Creation Time: ...
    DeviceID: ...
```

and so does DSInternals, which is the module people actually audit key credentials with:

```
PS C:\> Get-ADObject -Identity "CN=svc:test,CN=Users,DC=mylab,DC=local" -Properties 'msDS-KeyCredentialLink' |
          Select -ExpandProperty 'msDS-KeyCredentialLink' |
          Get-ADKeyCredentialLink -DNWithBinaryData { $_ }

Usage DeviceId                             CreationTime
----- --------                             ------------
  NGC bd1ca139-238d-8f45-9dc3-6906cf82e106 ...
```

both read every key on the colon object, no errors. so is this a "linux" bug? not exactly. watch what happens when i run certipy's own windows build on the same box:
```
PS C:\> .\certipy.exe shadow list -account svctest -u administrator@mylab.local -p 123 -dc-ip 192.168.69.70
Certipy v5.1.0 - by Oliver Lyak (ly4k)

[-] Failed to process Key Credential binary: Invalid DNWithBinary format: expected 4 parts but got 5
[*] DeviceID: Unknown | Creation Time (UTC): Unknown
```

same failure, on windows. because it's the same python code. the split isn't linux vs windows, it's python vs C#. every python tool here (bloodyAD's own parser, certipy's own parser, and the python dsinternals that pywhisker and nxc share) reimplemented the DN-With-Binary split naively, while the C# originals (Whisker, DSInternals) get it right. the python dsinternals is literally a port of the C# DSInternals, and the port is the one that's broken.

## the patch

the C# tools get this right, so there's a ready reference for the fix. DSInternals' C# parser (which Whisker also bundles) never splits on every colon. it locates the first three colons by index and takes everything after the third as the DN, verbatim:

```csharp
// DSInternals.Common/Data/DNWithBinary.cs
int leading  = dnWithBinary.IndexOf(':', 2);            // colon after "B:"
int trailing = dnWithBinary.IndexOf(':', leading + 1);  // colon before the DN
string dn    = dnWithBinary.Substring(trailing + 1);    // DN = the rest, colons and all
```

because it grabs the remainder with `Substring` instead of splitting, any colons inside the DN just come along for the ride.

the python side is a port of that exact class, but it rewrote the logic to count colons and split on all of them, which is what breaks the moment a DN contains at least one. we'd just match the C# style: cap the split at three so everything after the third colon lands in the DN field untouched.

with the patch applied, bloodyAD parses the same account instead of choking on it:

```console
$ bloodyAD --host $IP -d $DOM -u administrator -p "$PASSWORD" get object svctest --attr msDS-KeyCredentialLink
distinguishedName: CN=svc:test,CN=Users,DC=mylab,DC=local
msDS-KeyCredentialLink.0.KeyID: 69aff82dc26ee8659581f5d55a307536d65125f37f0ac16d1595a9bbccefe500
msDS-KeyCredentialLink.0.DeviceId: 39a11cbd8d23458f9dc36906cf82e106
msDS-KeyCredentialLink.0.KeyCreationTime: e04104687e95dd01

$ bloodyAD --host $IP -d $DOM -u administrator -p "$PASSWORD" remove shadowCredentials svctest
[+] All keys removed
```

the same change fixes every case discussed here across the other tools too, the full before/after for each is in the linked PRs.

i opened the following PRs to fix this:

- bloodyAD: [CravateRouge/bloodyAD#145](https://github.com/CravateRouge/bloodyAD/pull/145)
- certipy: [ly4k/Certipy#400](https://github.com/ly4k/Certipy/pull/400)
- pydsinternals (fixes both pyWhisker and nxc): [p0dalirius/pydsinternals#17](https://github.com/p0dalirius/pydsinternals/pull/17)

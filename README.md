<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="TLSGuard">
  </picture>
</p>
<!-- /logo -->

# TLSGuard

TLSGuard connects to a server, looks at how its TLS is set, and grades it from A+ to F
with the reasons and what to change. It reads the certificate, asks for each version of
TLS in turn, and looks at the cipher, forward secrecy and HSTS. It takes one server or a
list, and can stop a pipeline when a grade is too low.

It is one Python package that needs nothing but Python 3.9 or newer.

**Use it only on servers you own or have written permission to test.**

## Run it

```bash
git clone https://github.com/SiteQ8/TLSGuard.git
cd TLSGuard

python3 -m tlsguard scan www.bank.example
python3 -m tlsguard scan www.bank.example api.bank.example:8443
python3 -m tlsguard scan --from-file hosts.txt
```

To have it as the command `tlsguard`:

```bash
pipx install git+https://github.com/SiteQ8/TLSGuard.git
```

## What it prints

This is its real output for three of the servers in the lab of the tests:

```
good.example:443   A+
  Trust        trusted
  Certificate  issued by Lab Authority, ends in 180 days (Jun 20 15:39:56 2027)
               covers good.example  [matches host]
  Protocols    SSL 3.0 untested   TLS 1.0 off   TLS 1.1 off   TLS 1.2 on   TLS 1.3 on
  Cipher       TLSv1.3  TLS_AES_256_GCM_SHA384  [forward secrecy]
  HSTS         max-age=31536000; includeSubDomains
  Nothing found

expired.example:443   F
  Trust        not trusted  certificate has expired
  Certificate  issued by Lab Authority, ended 5 days ago (Dec 17 15:39:56 2026)
               covers expired.example  [matches host]
  Protocols    SSL 3.0 untested   TLS 1.0 off   TLS 1.1 off   TLS 1.2 on   TLS 1.3 on
  Cipher       TLSv1.3  TLS_AES_256_GCM_SHA384  [forward secrecy]
  HSTS         max-age=31536000; includeSubDomains
  Findings
    CRITICAL Certificate expired
             Renew it, and let the renewal run by itself from now on.

old-versions.example:443   C
  Trust        trusted
  Certificate  issued by Lab Authority, ends in 180 days (Jun 20 15:39:57 2027)
               covers old-versions.example  [matches host]
  Protocols    SSL 3.0 untested   TLS 1.0 on   TLS 1.1 on   TLS 1.2 on   TLS 1.3 on
  Cipher       TLSv1.3  TLS_AES_256_GCM_SHA384  [forward secrecy]
  HSTS         max-age=31536000; includeSubDomains
  Findings
    HIGH     TLS 1.0 enabled
             Disable TLS 1.0 and require TLS 1.2 or newer.
    HIGH     TLS 1.1 enabled
             Disable TLS 1.1 and require TLS 1.2 or newer.
```

`off` means that the server refused the version, and `untested` that nothing was learned:
this machine cannot offer it, or the server gave no answer in time. SSL 3.0 is untested
nearly everywhere, because the OpenSSL of today is built without it.

## The grade

It starts at A+ and each fault sets a ceiling. The lowest one is the grade.

| Grade | What brings it down to this |
| --- | --- |
| A+ | Nothing found |
| A | No HSTS, or for less than 180 days, or no TLS 1.3 |
| B | No forward secrecy, or the certificate ends within 30 days |
| C | TLS 1.0 or 1.1 is on, a weak cipher, or the certificate ends within 7 days |
| F | The certificate has ended, does not name the host, or comes from an authority that is not trusted. Or SSL 3.0 is on, or neither TLS 1.2 nor 1.3 is |
| ERR | No connection, or no TLS session, so there is nothing to grade |

## Options

| Option | What it does |
| --- | --- |
| `--from-file PATH` | Reads the hosts from a file, one on each line |
| `--format json` | Prints JSON |
| `--min-expiry-days 45` | Lowers the grade to B when the certificate ends within so many days. 30 when not given |
| `--fail-under B` | Ends with 1 if a host is graded below B, or could not be graded |
| `--concurrency 16` | How many hosts at once. 8 when not given |
| `--timeout 5` | Seconds to wait for each connection. 8 when not given |
| `--no-protocols` | Does not ask for each version |
| `--no-hsts` | Does not look for HSTS |
| `--no-color` | Prints without colour |

It ends with 1 when a host is below the grade set with `--fail-under`, and with 2 when it
could not start, for example because the list of hosts cannot be read. Otherwise it ends
with 0, whatever the grades are.

## In a pipeline

Every morning, and the job fails before the certificate does:

```yaml
name: tls
on:
  schedule:
    - cron: "0 4 * * *"
  workflow_dispatch:
jobs:
  grade:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/SiteQ8/TLSGuard.git
      - run: tlsguard scan --from-file hosts.txt --fail-under B
```

## The lab

```bash
python3 tests/lab.py
```

It starts thirteen servers on your own machine. Two are set right, a web server and a mail
server, and each of the others has a fault: a certificate that has ended or names another
host, an old version left on, a cipher without forward secrecy, a port that does not speak
TLS and so on. Then it runs TLSGuard on them, and on a name where nothing answers.
Nothing leaves the machine, so it is a safe place to learn what each fault looks like. It
needs the `openssl` command.

The same servers are used by the tests:

```bash
python3 -m unittest discover -s tests
```

## What it does on the network

Nine short connections to each host, one after another, and up to eleven when it refuses
what a current client offers: ordinary handshakes, one for each version, and one `GET /`
to read the HSTS header. It sends nothing else and tries no attack. The old versions are
offered only to see whether they are taken.

## Limits

- It sees what one address answers. Behind a load balancer the next server may be set
  another way
- It names the cipher that was agreed on and does not list all that the server would take
- It does not ask whether a certificate was revoked
- Trust is judged with the authorities of the machine it runs on, so an internal authority
  has to be installed there

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

TLSGuard is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). When a version or a cipher is withdrawn, the grade changes in the tool, the lab gets a server that shows why, and the chapter on cryptography is revised to match. It adds:

- A lab of thirteen servers on the student’s own machine, eleven of them with a fault to find (chapter 7, Cryptography and Trust Infrastructure)
- Asking a server for each version of TLS in turn, and the difference between a version it refused and one that was not tested (chapter 8, Network and Cloud Security, Residency and Sovereignty)
- A pipeline step that fails some days before the certificate does (chapter 9, Application Security and Open Banking)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;TLSGuard أداة لمدير الخوادم تتصل بالخادم وتنظر كيف ضبط فيه TLS، ثم تعطيه تقديرا بالحروف أعلاه A+ وأدناه F، مع الأسباب وما ينبغي تغييره.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

إذا أوقف العمل بإصدار أو خوارزمية تغير التقدير في الأداة وأضيف إلى المختبر خادم يبين السبب، وعلى ذلك يعدل فصل التشفير.

- مختبر من 13 خادما على جهاز الطالب، وفي 11 منها عيب يبحث عنه (الفصل 5، التشفير)
- سؤال الخادم عن كل إصدار من TLS وحده، والفرق بين إصدار رفضه الخادم وإصدار لم يختبر (الفصل 7، أمن الشبكات)
- خطوة في خط التسليم المستمر تفشل قبل أن تنتهي الشهادة بأيام (الفصل 9، أمن التطبيقات والتطوير الآمن)

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT, see [LICENSE](LICENSE).

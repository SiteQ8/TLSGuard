# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> TLSGuard

<!-- film -->
![Ten seconds of TLSGuard: a server is graded C, then A+ after three of its settings are changed](about/flow.gif)

A grade for your server’s TLS, and what would raise it.

**[How it works](https://github.3li.info/tlsguard/)** | [بالعربية](#بالعربية)
<!-- /film -->

It reads the certificate, asks for each version of TLS in turn, and looks at the cipher,
forward secrecy and HSTS. It takes one server or a list, and can stop a pipeline when a
grade is too low. It is one Python package that needs nothing but Python 3.9 or newer.

To see which of many certificates ends first, use
[TLS Cert Expiry Radar](https://siteq8.github.io/tls-cert-expiry-radar/) instead.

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

This is its real output for three of the servers in the lab of the tests, as a file gets
it. In a terminal the lines are broken to fit its width.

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
  another way.
- It names the cipher that was agreed on and does not list all that the server would take.
- It does not ask whether a certificate was revoked.
- Trust is judged with the authorities of the machine it runs on, so an internal authority
  has to be installed there.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 7 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), asks four things of TLS: current versions only, modern ciphers, certificates from trusted authorities with the right names, and HSTS. TLSGuard asks a running server the same four.

TLSGuard is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
درجة لإعداد TLS في خادمك وما الذي يرفعها.

**[شرحها](https://github.3li.info/tlsguard/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

يطلب فصل التشفير في كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) تعطيل الإصدارات القديمة من TLS وضبط HSTS وترك الشهادات ذاتية التوقيع في الأنظمة العاملة، وهذه من الأشياء التي تنزل بها الدرجة هنا، ومختبر الأداة يريك كل واحد منها على خادم يعمل.

&rlm;TLSGuard من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT, see [LICENSE](LICENSE).

# Changelog

## Unreleased

- A list given with `--from-file` that cannot be read ends the run with 2. The other hosts
  used to be checked without it, and a pipeline passed
- The report keeps to the width of the terminal. The line of the versions is longer than
  80 columns, and the terminal used to break it in the middle of a word

## 0.2.0, December 2026

- TLS 1.0 and 1.1 are found again. Current versions of OpenSSL do not offer them at the
  usual security level, so every server came back as "untested"
- No answer in time is "untested" and no longer "refused"
- A port without a TLS session is `ERR`, with the reason. It used to be an F for a
  certificate that nobody had seen
- The grade no longer depends on the version of Python. Since 3.13 it turns down
  authorities that browsers accept
- HSTS is judged only where the port speaks HTTP. What you skip with an option is not
  counted as a fault, and a value in quotes is read
- Certificates that name an address are matched
- A wrong grade after `--fail-under` is refused before the scan and not after it
- `tests/lab.py`: servers on your own machine, most of them with a fault to find

## 0.1.0, 2025

- First version

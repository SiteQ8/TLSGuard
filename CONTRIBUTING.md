# Contributing

There is nothing to install. Run the tests with:

```bash
python3 -m unittest discover -s tests
```

| File | What it does |
| --- | --- |
| `tlsguard/audit.py` | Connects to a host and gathers the facts |
| `tlsguard/protocols.py` | Asks for each version of TLS |
| `tlsguard/certs.py` | Reads the certificate |
| `tlsguard/grading.py` | Makes findings and a grade out of the facts |
| `tlsguard/report.py` | Prints them |
| `tests/lab.py` | The servers that the tests run against |

A new check gathers its fact in `audit.py` and judges it in `grading.py`. Give the lab a
server that has the fault, and one line in `tests/test_lab.py` with the grade it should
get. A test never reaches a server outside the machine.

Two rules keep the results worth trusting:

1. What was not seen is not a fault. Say "untested" or `ERR`, never "refused".
2. The tool stays an ordinary client. Nothing that a server could take for an attack.

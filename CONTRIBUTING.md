# Contributing to netblast

Bug reports, tests, new services and new vendors are all welcome. You don't need to be a Python expert: a config that netblast gets wrong is one of the most useful things you can send.

## Report a wrong result

Open an issue with:

1. The smallest config that shows the problem
2. What netblast said, and the command you ran
3. What a real router or simulator does, such as the output of `show ip route` or a connection test

**Never post a real company config.** Rebuild the problem with made-up names, addresses and passwords. netblast's secret removal does not hide hostnames or IP addresses.

If netblast fails to remove a secret, report the type of command and use a fake value.

## Set up

You need Python 3.10 or newer.

```
git clone https://github.com/ysraelll/netblast
cd netblast
pip install -e ".[dev]"
pytest
```

## Rules that keep results trustworthy

- **Never guess.** If netblast can't model something that could change the answer, the result must be `unknown` with a warning. A blocked path shown as open wastes time, but an open path shown as blocked is dangerous.
- **Remove secrets first.** Config text must go through `redact()` before anything else reads it.
- **Never contact a device.** netblast only reads files.
- **Keep the core free of dependencies.** Only the MCP server needs an extra package.

## Common changes

### Add a service

Add one line to `SERVICES` in `src/netblast/network.py`:

```python
Service("vnc", "tcp", 5900, "takeover"),
```

The last value says what an attacker gains: `takeover` for control of the host, `data` for access to stored information, or `app` for an ordinary service such as a website. Suggested fixes block `takeover` and `data`, but not `app`.

### Support another IOS command

1. Add a test with a small config, and the result you expect from a real router.
2. Teach the parser in `src/netblast/ios.py` to read the command. OSPF commands belong in `src/netblast/ospf.py`.
3. If the command was listed as not modeled, remove that warning.

OSPF NSSA areas are a good place to start: paths that depend on them currently show as unknown.

### Hide another kind of secret

Add a pattern to `src/netblast/redact.py`, and an example line to `test_secrets_are_removed` in `tests/test_netblast.py`.

### Add a vendor

This is a bigger job, so please open an issue first. You will need:

- A parser that returns the same `Device` as `src/netblast/ios.py`
- A way for `Network.load` to pick the right parser. `src/netblast/detect.py` already recognizes several vendors in order to reject them
- Suggested fixes in the vendor's own commands, since `src/netblast/blast.py` writes IOS
- A small sample network with made-up data

## Send a pull request

1. Keep it to one change.
2. Include a test that fails without your change.
3. Run `pytest`. The same tests run automatically on Linux and Windows.
4. Say how you know the expected result is right: a real router, a simulator or vendor documentation.

If you change routing, please also run [the lab](lab/README.md).

By contributing, you agree that your work is released under the [MIT license](LICENSE).

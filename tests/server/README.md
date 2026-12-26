# Installing for real

Installs Aerish WAF on a clean server the way [the guide](../../deployment/server/README.md) says, then
uses it like its owner and its visitors do: real Docker, real images, real requests. It needs Node 20
or newer and no packages.

**Only for a machine that is thrown away afterwards.** The test uses ports 80 and 443, restarts Docker
or the whole server, and leaves files behind.

| File | What it does |
| --- | --- |
| `run.js` | the test, part by part; `lib.js` has its helpers |
| `vm.sh` | makes a clean server: a virtual machine with Debian, Ubuntu or Rocky Linux |
| `app.py` | the application behind the WAF |

```bash
# This machine is the server:
THROWAWAY=1 node tests/server/run.js
# A virtual machine is the server (x86_64 Linux with KVM):
tests/server/vm.sh debian12
THROWAWAY=1 SERVER="ssh -F vm/ssh vm" HTTP_PORT=8080 HTTPS_PORT=8443 VISITOR=10.0.2.2 node tests/server/run.js
# Only some parts, in this order:
THROWAWAY=1 node tests/server/run.js install console protect
```

| Part | What has to work |
| --- | --- |
| `buildx` | without Buildx the installer says what is missing and changes nothing |
| `install` | `./aerish install`, and that a second one changes nothing |
| `console` | the one-time password, the first sign-in, the version |
| `protect` | an application on the server, Monitor and Block mode, the log, masking |
| `suites` | the attack suites of [`tests/waf`](../waf) |
| `address`, `container` | the address of a visitor from outside; an application in a container |
| `https`, `acme` | an own certificate; an automatic one, from Pebble instead of Let's Encrypt |
| `care` | `backup`, `restore` with good and broken files, `password`, `stop`, `start`, `status` |
| `second` | a second copy is refused; with a name of its own it runs next to the first, also with its backup |
| `docker`, `reboot` | the sites are protected again by themselves |
| `upgrade`, `broken` | a new version; four broken ones, each of which has to give way to the old one |
| `charts`, `ipv6`, `firewall` | `./aerish enable traffic` and `ipv6`; ufw |
| `remove`, `move`, `package` | `uninstall`; a new server with the old backup; a release without internet, and one for another processor |

A push to the branch `uji-pasang` runs all of it on GitHub, on four systems of GitHub itself and in six
virtual machines with as little memory as the guide asks for.

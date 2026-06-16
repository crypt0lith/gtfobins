# gtfobins

Wrapper script around the [GTFOBins](https://gtfobins.org) [JSON API](https://gtfobins.org/api.json).

Search for abusable Unix executables without leaving the command line!

## Usage

```
gtfobins [--all] [--stdin]
         [-c | --one-line]
         [-x EXPR]
         [--shell] [--cmd] [--revshell] [--bind]
         [--write] [--read] [--upload] [--download]
         [--library-load] [--privesc] [--inherit]
         [--low-priv] [--sudo] [--suid] [--cap]
         [BIN ...]

executables:
  BIN                   search for the given executable(s).
                        if the given argument is pathlike, the basename is treated as the executable name
  --all                 search all available GTFOBins executables
  --stdin               read executables from stdin

code view options:
  -c, --code            show GTFOBins code for each match
  --one-line            show GTFOBins code for each match as their oneliner equivalent.
                        note:
                            this option is not context-aware;
                            input sent to spawned tty processes will be concatenated with normal shell commands

filter options:
  -x, --expr EXPR       expression like `function [ '[' context[,...] ']' ] [,...]`,
                        where matches satisfy at least one permutation.
                        example: `gtfobins -x 'shell[sudo,suid],file-write' --all`

function filters:
  --shell               spawns an interactive system shell
  --cmd                 runs non-interactive system commands
  --revshell            sends back a reverse system shell to a listening attacker
  --bind                binds a system shell to a local port waiting for an attacker to connect
  --write               writes data to local files
  --read                reads data from local files
  --upload              uploads local data
  --download            downloads remote data
  --library-load        loads shared libraries that may be used to run arbitrary code in the same execution context
  --privesc             provides a mechanism for privilege escalation by indirectly enabling elevated privileges,
                        such as setting the SUID bit or modifying the ownership of another executable
  --inherit             inherits functions from another

context filters:
  --low-priv            can be performed by any unprivileged user
  --sudo                is performed by the privileged user if executed via `sudo`,
                        because the acquired privileges are not dropped
  --suid                is performed by the privileged user if the executable has the SUID bit set and the right ownership,
                        because the *effective* privileges are not dropped
  --cap                 is performed bypassing the usual kernel permission checks if the executable has certain capabilities set
```

### Example Usage

```shell-session
$ gtfobins -x 'shell[sudo]' --all | shuf | head | sort | column -t
dash       shell[sudo]
dotnet     shell[sudo]
ed         shell[sudo]
jjs        shell[sudo]
jshell     shell[sudo]
ksh        shell[sudo]
rsync      shell[sudo]
rtorrent   shell[sudo]
smbclient  shell[sudo]
zathura    shell[sudo]

$ gtfobins --shell -c find
find
└── shell[sudo,unprivileged]
    find . -exec /bin/sh \; -quit
└── shell[suid]
    find . -exec /bin/sh -p \; -quit

$ command -v find | gtfobins --shell --one-line --stdin
find:shell[sudo,unprivileged]	find . -exec /bin/sh \; -quit
find:shell[suid]	find . -exec /bin/sh -p \; -quit
```

## Installation

Install using your preferred package manager (`uv`, `pipx`, etc.):
```shell
uv tool install git+https://github.com/crypt0lith/gtfobins.git
```

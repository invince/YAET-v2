#!/bin/sh
# busybox telnetd bootstrap: -F foreground, -l /bin/login exercises real login.
set -eu

exec telnetd -F -l /bin/login -p 23

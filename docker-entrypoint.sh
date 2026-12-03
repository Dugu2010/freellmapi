
#!/bin/sh
set -e

# Hostless restricts setpriv/chown operations.
# Run using the container's existing user instead.
exec "$@"

# Source this before running Go verification in the uid69529 workspace.
# It pins a working Go 1.25 toolchain and the pre-populated module cache so
# that `go test`/`go build` work offline (the machine's default `go` is 1.21
# and the outbound proxy on 127.0.0.1:7890 is not running).

if [ -x /home/dev/tools/go1.25.10/bin/go ]; then
  export PATH=/home/dev/tools/go1.25.10/bin:$PATH
elif [ -x /home/dev/go1.27/bin/go ]; then
  export PATH=/home/dev/go1.27/bin:$PATH
elif [ -x /home/dev/.local/go1.27.4/bin/go ]; then
  export PATH=/home/dev/.local/go1.27.4/bin:$PATH
fi

export GOTOOLCHAIN=local
export GOPATH=/home/dev/go
export GOMODCACHE=/home/dev/go/pkg/mod
export GOPROXY=off
export GOSUMDB=off
export GOFLAGS=-mod=readonly

WORK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
export GOTMPDIR="$WORK_DIR/tmp"
mkdir -p "$GOTMPDIR"

# The ambient proxy variables point at a dead local port and make every go
# network attempt hang; module resolution is offline via the cache anyway.
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

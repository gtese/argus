module github.com/gtese/argus/agent

go 1.24

require (
	github.com/cilium/ebpf v0.19.0
	github.com/gtese/argus/contracts v0.0.0
	golang.org/x/sys v0.31.0
)

replace github.com/gtese/argus/contracts => ../contracts

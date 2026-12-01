---
title: Basic health of {service}
params:
  service: "checkout|payments"
---
Quick resource check of one shop service: disk, memory, load and its newest log lines.

## 1. Resources
```probe
run_check host={service} check=disk
run_check host={service} check=memory
run_check host={service} check=load
```

## 2. Newest log lines
```probe
run_check host={service} check=app_log lines=15
```

## Reading it
- Disk over 90% or load far above the CPU count: resource problem, not an application bug.
- Otherwise, the log lines usually name the failing dependency.

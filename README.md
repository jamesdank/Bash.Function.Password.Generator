# Password generator

The original interactive Bash function is in [password.generator.sh](password.generator.sh).

The isolated Python/Caddy web prototype is in [caddy-rotation](caddy-rotation/README.md). It displays a 40-character password, rotates it every five minutes, and delegates Caddy HTTP Basic Authentication checks to the same private gateway. Installation, testing, version checks and recovery instructions are included.

Licensed under the [MIT License](LICENSE).

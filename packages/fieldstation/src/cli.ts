#!/usr/bin/env node
import { runCli } from "@fieldstationsh/cli";

const res = await runCli(process.argv.slice(2));
if (res.stdout) process.stdout.write(res.stdout);
if (res.stderr) process.stderr.write(res.stderr);
process.exitCode = res.code;

# Traffic checklist

Copy the answers into the PR.

## What reaches the wire?

1. Which hosts receive packets: the target's, a third-party provider's, or nobody's (offline)?
2. Does it do more than an ordinary visitor would? Any "yes" makes it **active**:
   - [ ] connects to ports other than the web ports already known to be open
   - [ ] speaks a protocol to a service to see how it answers
   - [ ] sends a payload, a crafted header, a fuzzed or guessed path in bulk
   - [ ] tries a username, password, token or key anywhere, including checking a found secret with its issuer
   - [ ] brute-forces DNS names
   - [ ] writes, uploads, registers or changes anything
3. How many requests per host, and per scan? What are the caps?
4. Could the target be someone else's (a guessed name, a CDN edge, a shared IP, a lookalike)? What stops that?
5. Does the tool fetch, update or phone home by itself?

## Which tier?

| Class | Meaning | `StageDef.traffic` | Default |
|---|---|---|---|
| Passive | No packets to target hosts: provider APIs, public datasets, offline analysis | `none` | May be on |
| Passive | DNS lookups through resolvers. The target's name servers may see the query | `dns` | May be on |
| Light-touch | Ordinary requests, about one per host | `light` | May be on; off if targets are guessed or may be third-party |
| Active | Anything else | `active` | Always `default=False` |

A light stage with an optional active mode stays `light` and names the option in `active_switch`.

## An active stage also needs all of these

- [ ] the authorisation check and the `?confirm=active` 428 gate on every way to start it: start, retry **and resume**
- [ ] its own confirmation inside the stage (`await_confirmation`) before the first packet
- [ ] dropped from scheduled re-scans (`scheduler.clone_scan`, through `without_active`)
- [ ] third-party, CDN and cloud-edge hosts excluded
- [ ] a log line for every probe
- [ ] a test for each of the above

Never build it, whatever the tier: password guessing or spraying, anything that changes the target, or a loop that picks
its own targets.

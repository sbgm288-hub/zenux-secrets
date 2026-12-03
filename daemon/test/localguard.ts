// Unit tranche for the daemon's local-only request guard (#71). Pure function, no server:
// proves DNS-rebinding / cross-origin Hosts are rejected and legit local Hosts pass.
import { isLocalRequest } from '../lib/localguard'

// NARROWED 2026-08-16 (#305), matching the shipped 0.2.4 build: the allow-list is now literal
// loopback addresses only. `localhost` and `*.localhost` are resolvable NAMES — exactly the
// shapes a rebinding attacker can influence — while a literal address is not, and `0.0.0.0` was
// never a loopback address. The three expectations that flipped are marked; they asserted the
// previous, wider rule and are updated deliberately rather than deleted.
const cases: Array<[string, string | undefined, string | undefined, boolean]> = [
  // label, Host, Origin, expected-allowed
  ['localhost NAME is no longer local', 'localhost:14323',    undefined,                     false], // flipped
  ['127.0.0.1',                 '127.0.0.1:14323',            undefined,                     true],
  ['branded *.localhost rejected', 'app.zenux.localhost:14323', undefined,                   false], // flipped
  ['0.0.0.0 was never loopback','0.0.0.0:14323',              undefined,                     false],
  ['IPv6 loopback',             '[::1]:14323',                undefined,                     true],
  ['same-origin dashboard',     '127.0.0.1:14323',            'http://127.0.0.1:14323',      true],
  ['name-based same-origin now rejected', 'localhost:14323',  'http://localhost:14323',      false], // flipped
  ['DNS-rebind foreign Host',   'evil-attacker.com:14323',    undefined,                     false],
  ['foreign Origin, local Host','127.0.0.1:14323',            'https://evil-attacker.com',   false],
  ['sneaky evil.localhost.evil.com', 'evil.localhost.evil.com:14323', undefined,             false],
  ['missing Host',              undefined,                    undefined,                     false],
]

let pass = 0
for (const [label, host, origin, want] of cases) {
  const got = isLocalRequest(host, origin)
  const ok = got === want
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label} -> ${got} (want ${want})`)
  if (ok) pass++
}
console.log(`\n${pass}/${cases.length} passed`)
process.exit(pass === cases.length ? 0 : 1)

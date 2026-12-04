# midge-redaction

Redact secrets and personal data from logs, HTTP headers, URLs, request and response bodies and HAR files, before
they leave the machine. Zero dependencies, runs in the browser, in service workers and in Node.

It is the redaction core of [Midge](https://midge.dev), the free bug reporter that attaches the console and network
logs to a screen recording: everything a recording carries goes through this package in the user's browser, before
upload. The same code powers the free online [HAR sanitizer](https://midge.dev/tools/har-sanitizer).

```sh
npm install midge-redaction
```

```js
import { redactUrl, redactHeaders, redactBody, redactText } from 'midge-redaction';

redactUrl('https://api.example.com/v1/me?token=abc123&page=2');
// → https://api.example.com/v1/me?token=[REDACTED]&page=2

redactHeaders([{ name: 'Authorization', value: 'Bearer eyJhbGciOi…' }, { name: 'Accept', value: 'application/json' }]);
// → [{ name: 'Authorization', value: '[REDACTED]' }, { name: 'Accept', value: 'application/json' }]

redactBody('{"email":"jane@example.com","password":"hunter2","plan":"pro"}', 'application/json');
// → {"email":"j***@example.com","password":"[REDACTED]","plan":"pro"}

redactText('login failed for jane.doe@example.com, card 4242 4242 4242 4242');
// → login failed for j***@example.com, card [REDACTED]
```

## What it finds

- **Headers:** `Authorization`, `Cookie`, `Set-Cookie`, API key and session headers, and any you add.
- **URLs:** secret query parameters (`token`, `api_key`, `code`, `signature`…) and the password in `user:password@` addresses.
- **Bodies:** JSON, form-encoded and multipart fields by name (`password`, `newPwd`, `otp_code`, `card_number`,
  `client_secret`…), without touching settings about secrets such as `max_tokens` or `session_timeout`.
- **Free text** (console lines, error messages, bodies of any type): JWTs, bearer tokens, private keys, card numbers
  (Luhn-checked), well-known API key formats (AWS, Stripe, GitHub, Slack, Google…), emails and phone numbers (masked).
- **HAR files:** all of the above across every entry, with a count of what was removed.

Over-redaction is preferred to a leak: when a value is ambiguous it is hidden.

## API

```js
import { createRedactor, redactHar, createReport } from 'midge-redaction';

// One redactor with your own field and header names, and a running count of what it hid.
const redact = createRedactor({ extraFieldNames: ['customer_ref'], extraHeaderNames: ['x-tenant-key'] });
redact.url(url);
redact.headers(headers);          // array of { name, value } or a plain object
redact.body(body, contentType);
redact.json(value);
redact.text(line);
redact.har(har);
redact.report();                  // { header: 2, bodyField: 1, jwt: 1, … }

// A whole HAR file in one call.
const { har: clean, report } = redactHar(JSON.parse(harText));
```

Lower-level helpers: `redactText`, `redactJson`, `redactBody`, `redactHeaders`, `redactUrl`, `redactSecretValues`
(replace values known to be secret, also URL-encoded and JSON-escaped), `isSensitiveField`, `isSensitiveHeader`,
`isLikelyCardNumber`, `isLuhnValid`, `maskEmail`, `maskPhone`. Types are included (`src/index.d.ts`).

## Develop

```sh
npm install
npm test
```

This repository is published from the Midge monorepo; issues and pull requests are welcome here.

## License

MIT

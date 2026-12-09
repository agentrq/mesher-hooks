# Fixtures

`payload.json` is the example under "JSON payload" on
<https://docs.bugsnag.com/product/integrations/data-forwarding/webhook/>,
which is annotated JavaScript rather than JSON, made into JSON with nothing
added:

- its `//` comment lines and `...` placeholder lines dropped (so the
  `metaData` objects it elides are empty);
- its keys quoted;
- three slips put right: the missing comma after `1235: "    end"` in
  `exceptions[0].stacktrace[0].code`, the `stacktrace` array closed before
  `registers` (it was closed after it), and the missing comma after
  `exceptions`.

Every value is the docs' own. It holds every object at once (`error`,
`comment`, `release`, with `trigger.type` `exception`); the tests change
`trigger` (and drop objects) to make each trigger's body.

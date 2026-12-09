# Your schema-only AI tool leaks on the error message

*Draft. Not published yet.*

There is a popular way to analyze private data with a cloud model: don't send the rows. Send the column names and types, let the model write the code, and run the code on your own machine. The model never sees a customer.

Until the code fails.

Here is a payments file. Somebody typed a note into the amount column of one row:

```text
payment_id,note,amount
P-8212,wire,3816.59
P-8219,wire,see Alice Henderson
P-8226,wire,7712.04
```

The model knows there is a column called `amount` and that it should add it up, so it writes the obvious thing:

```python
total += float(row["amount"])
```

And Python answers:

```text
ValueError: could not convert string to float: 'see Alice Henderson'
```

The code has to be fixed, so the tool sends the error back to the model. That is how every "fix the error and try again" loop works. The schema was clean, the first prompt was clean, and the second one contains a customer's name.

This happens in ordinary use, because error messages quote the value that caused them. Databases do it too: `invalid input syntax for type numeric: "..."`, or `Key (email)=(...) already exists`.

## "We scrub the error first"

That was our answer as well. SmokeGlass took the traceback, removed quoted strings and file paths, removed every value it knew from your files, and scanned what was left, including Base64, hex and a dozen other encodings.

Then we tried to get around it, and it took one line:

```python
raise ValueError(name[::-1])
```

`nosredneH ecilA` isn't a value in your file. No list of encodings is complete, and the model wrote the program, so the program decides what the error says. A scrubber has to recognize every possible disguise. The script only needs one it doesn't know.

You don't need a malicious model for this to matter. But "the model would never do that" is a strange foundation for a privacy tool.

## Send nothing from the error

So now nothing from the error text is sent. What the model gets is put together from things it already has:

- the type of the exception, from a fixed list
- the line of its own code that failed
- one of a set of fixed sentences

For the payments file, this is the whole description in the second request:

```text
What went wrong:
ValueError: could not convert a cell's text to float
Line 4: total += float(row["amount"])
```

That's enough to fix it. Wrap the conversion in a `try`, count what was skipped, done. And if the script raises an error with a reversed name in it, the model learns that line 12 raised a `ValueError`.

It isn't zero information. Which line failed is a small signal that depends on your data, and a script could use it on purpose. So there are at most two repairs per question. We think a few bits with a limit on them is a better deal than free text with a filter on it.

## Check your own tool

If you use something that promises to send only the schema, try this:

1. Take a small made-up CSV and put `see Alice Henderson` into a number column.
2. Ask for the total of that column.
3. Look at the second request. A local proxy works, and so does pointing the tool at a server of your own that logs what it gets.

If you find Alice in there, the schema was never the problem.

## Try SmokeGlass

SmokeGlass is open source (MIT, Rust). It has a browser app without a server, a command line tool, and a plugin that keeps customer records out of Claude Code. To see every byte that would be sent, without a key and without a network connection:

```sh
smokeglass run payments.csv --prompt "Total of all payments" --dry-run --inspect
```

The [risk register](https://github.com/SiliconState/SmokeGlass/blob/main/docs/RISK_REGISTER.md) says what it doesn't protect against. If you get something past it, [tell us](https://github.com/SiliconState/SmokeGlass/security/policy).

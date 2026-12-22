# Case File 5: coreburnd, a bug the stack never had

Unit five is a genuinely new service -- a batched-record store, not
another `ECHO`/`NOTE` variant. Dax Oyelaran almost relaxes reading
the diff. No obvious copy-without-a-length-check this time. The
`WRITE` command even looks careful: it validates its own size
calculation before doing anything with it.

It validates the wrong thing. `total = count * size` is checked
against the connection's read buffer, and that check is genuinely
correct -- for the value it's checking. Nobody asked what happens
when `count * size`, computed as an ordinary 32-bit multiply, stops
meaning what the two numbers that produced it would suggest. Pick
them right and the "safe, validated" total that comes out the other
side is a number that looks nothing like an overflow and everything
like a normal small write -- except it's not writing where the
service thinks a normal small write goes.

What's on the other side of that 64-byte buffer isn't a return
address, a saved frame, or anything a canary was ever watching. It's
just the next thing `malloc` handed out. Three mitigations deep into
this ladder, and the house still keeps some of its doors on a
foundation nobody checked for cracks.

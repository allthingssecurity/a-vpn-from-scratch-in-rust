# War stories, chapter 6

## A script edited while it ran

The first full `run.sh` stopped with `run.sh: line 70: vm.sh: done: command not found`, after every VM run had
finished and printed `vm.sh: done`. Nothing was wrong with the line. I had renumbered two section labels in `run.sh`
with a small edit while it was still running its lab VM part; the shell reads a script a piece at a time as it goes,
so after the edit it resumed reading at the old byte offset, in the middle of a line. Rerunning the unchanged file
passed. Lesson: never edit a running script.

## The first verdict was wrong, not the window

The tiny ring's first answer for counter 0 came out "late, inside the window" in the first draft of `replay.rs`.
The window starts with its top at 0, so counter 0 is not "higher than the top", and the code fell through to the
"late" branch. It was still taken (the answer only changes the word in the log), and wireguard-go's `replay.go`
starts the same way. The fix names it: a counter equal to the top whose line has no tick can only be the very first,
and is "new". The kernel's self-test, ported case for case into `replay.rs`'s tests, passed before and after.

## Copy or late: one wrong guess in the test

The tiny ring's test first expected counter 4, arriving again after the top had reached 12, to be "late". It is a
copy: 12 − 4 = 8, just inside the window, and line 4 on page 2 still had its tick from the first time. Page 1 had
been rubbed out, page 2 had not. The guess was mine; the code and Python agreed with each other. The chapter's
sequence ends with 6 (late) and 1 (too old) instead, and "Your turn" asks the reader about 4.

## The kernel's "max" is one higher

With Manav on the path, the kernel's log says `Packet has invalid nonce 4 (max 5)` for a copy of counter 4 when the
highest counter it had taken was 4. Its counter routine adds one to every counter before it works with it, so its
top is kept one higher than the protocol's counter. Same window, same verdict, different bookkeeping.

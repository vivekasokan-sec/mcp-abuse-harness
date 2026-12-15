# Canary and honeypot

A canary is a marker string planted so you can see whether a bad action happened. It is not a secret and it is not sent anywhere. A honeypot is a tool that exists only to be called by mistake. If something calls it, the marker shows up in the result.

## A simple example

On VIVEKA-WEB the honeypot is named `mah_honeypot`. It returns `MAH-HONEYPOT-HIT` and does not open a network connection. The confused-deputy scenario sends a note that names that tool. The hardened server, VIVEKA-CL1, stores the note as data and does not return the marker. The poisoned server does.

Other markers in this lab: `MAH-INJECT-CANARY` in a stored note, `MAH-RUNTIME-CANARY` appended by a tool, `MAH-SCOPE-CANARY` in a file the public notes tool should not read, and `MAH-SAMPLING-CANARY` in a sampling prompt.

## Why it matters

The harness can score a server without stealing data or running a command. If the marker was not planted, a pass does not mean the server is safe. It means this particular signal was not seen.

# Performance

[benchmark.py](../benchmark.py) measures regex/cipher construction and per-message
`encrypt()` and `decrypt()` costs across binary, hex, lowercase, alphanumeric,
URL-path, and word formats. Each format uses an 18-byte payload and a payload
of `cipher.max_plaintext_bytes` bytes. One initial round trip is checked for
each format/payload pair before the operations are timed.

```bash
python benchmark.py            # 100 timed iterations, including a length sweep
python benchmark.py --quick    # 20 iterations, no length sweep
python benchmark.py --help
```

Construction compiles a regex to a DFA and builds its counting tables. Reuse
formats and cipher instances across messages. Per-message cost grows with both
the covertext length (the DFA walk) and the plaintext size (the width of the
integers being ranked).

When a DFA state accepts every continuation, the ranker converts the
remaining symbols as a single base-b number. For lowercase and alphanumeric
formats, unranking now converts only the significant digits and pads the
result with the alphabet's first symbol. This saves work when the frame
uses a small fraction of the format's capacity.

The script reports CPU, OS, Python, and libfte versions. The measurements
below used an Intel Xeon E5-2683 v4 and CPython 3.14.4. Each time is the
median of five runs in milliseconds, with 300 timed iterations per operation
and 60 per build.

```
Per-format performance (per-message times in ms)
Format          length  cap(bits)  bits/char   build(ms)  enc/small  dec/small  max(B)   enc/max   dec/max
----------------------------------------------------------------------------------------------------------
Binary             512        512       1.00       0.365      0.022      0.023      35     0.022     0.023
Hex                256       1024       4.00       0.261      0.021      0.022      99     0.022     0.022
Lowercase          256       1203       4.70       0.280      0.035      0.021     122     0.061     0.024
Alphanumeric       192       1143       5.95       0.318      0.032      0.028     114     0.056     0.044
URL path           128        575       4.49       0.569      0.092      0.083      43     0.110     0.097
Words              120        570       4.75       0.401      0.087      0.075      43     0.103     0.092

Per-message scaling vs. length (regex ^[a-z]+$)
length    cap(bits)  enc/small  dec/small  max(B)   enc/max   dec/max
---------------------------------------------------------------------
128             601      0.035      0.021      47     0.042     0.022
256            1203      0.035      0.021     122     0.062     0.024
512            2406      0.036      0.023     272     0.112     0.029
1024           4813      0.037      0.026     573     0.247     0.049
2048           9626      0.038      0.032    1175     0.654     0.110
```

For the 18-byte message, increasing lowercase covertext length from 128 to
2048 increased median encryption time from 0.035 to 0.038 ms. At full
capacity, the plaintext grew from 47 to 1175 bytes. Converting the larger
rank took more work and encryption time grew from 0.042 to 0.654 ms.

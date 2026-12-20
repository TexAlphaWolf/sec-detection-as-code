# Benchmark

dac 1.0.0, Python 3.14.11, Linux x86_64, 12 CPUs; median of 3 runs.

## Evaluation

| Rules | Events | Evaluator | Time | Rule-event checks a second |
|---|---|---|---|---|
| 100 | 1,000 | dac (Python) | 324.4 ms | 308,261 |
| 100 | 1,000 | pySigma SQLite (table and queries) | 40.4 ms | 2,476,203 |
| 500 | 2,000 | dac (Python) | 3.33 s | 300,648 |
| 500 | 2,000 | pySigma SQLite (table and queries) | 431.8 ms | 2,315,894 |

## Differential test

3,000 random rules over 300 random events (seed 1): 3,000 rules compared, 900,000 rule-event pairs, 265,971 matches, 0 disagreements.

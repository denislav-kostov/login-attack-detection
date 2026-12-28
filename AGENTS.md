# Working rules

- Learning project: work in small steps the author can read, run and change. Do not write a detection rule or pick a threshold for the author; ask first.
- Write the pytest test before the code. Pydantic models use `strict=True` and `extra="forbid"`. Type hints and docstrings.
- Synthetic data only. No employer or vendor rules, thresholds, names or data.
- The server listens on 127.0.0.1 only. A bot may target only that address.
- Publishing to GitHub needs the author's explicit approval.

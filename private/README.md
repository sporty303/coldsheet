# Keep real recovery material here

Everything in this folder (except this README) is git-ignored. Put your **real**
transcribed sheet and any personal wordlists here so you never accidentally
commit a seed or password:

```bash
coldsheet recover --sheet private/my_sheet.json --show-xprv
coldsheet crack   --sheet private/my_sheet.json --words private/mywords.txt
```

Even better: work on an offline machine and delete these files when you are done.

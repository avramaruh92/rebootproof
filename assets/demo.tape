# Record with: go build -o rebootproof . && vhs assets/demo.tape   (from the repo root)
# The host is the generic sample in testdata/demo.json, replayed with --snapshot.

Output assets/demo.gif

Set Shell bash
Set FontSize 16
Set Width 1460
Set Height 500
Set Padding 22
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms
Set WindowBar Colorful

Hide
Type `export PS1='$ ' P="$PWD"; alias rebootproof="$P/rebootproof --snapshot $P/testdata/demo.json"; cd "$(mktemp -d)"`
Enter
Type "clear"
Enter
Show

Type "rebootproof --backup-path /srv"
Sleep 400ms
Enter
Sleep 7s

Type "clear"
Enter
Type `rebootproof --json | jq -r '.findings[] | .severity + "  " + .check'`
Sleep 400ms
Enter
Sleep 2500ms
Type `rebootproof > /dev/null; echo "exit $?"`
Sleep 400ms
Enter
Sleep 4s

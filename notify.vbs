Set objShell = CreateObject("WScript.Shell")
title = WScript.Arguments(0)
message = WScript.Arguments(1)
objShell.Popup message, 5, title, 64

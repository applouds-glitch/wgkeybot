// wgkeybot addition to the vendored MasterDnsVPN logger (not upstream).

package logger

import "io"

// ConsoleWriter, when set before a Logger is made, takes its console lines
// instead of os.Stdout. libwg-go is a shared library inside an Android app,
// where stdout goes nowhere; the host routes the lines to logcat, and so to
// the app's journal export.
var ConsoleWriter io.Writer

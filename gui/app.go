package gui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
)

func CreateAndRunApp() {
	myApp := app.New()
	window := myApp.NewWindow("Cryptographic Tools - SHA512")

	passwordTab := container.NewTabItem("Password Hashing", CreatePasswordTab(window))
	hmacTab := container.NewTabItem("HMAC", CreateHMACTab(window))
	pbkdf2Tab := container.NewTabItem("PBKDF2", CreatePBKDF2Tab(window))

	tabs := container.NewAppTabs(
		passwordTab,
		hmacTab,
		pbkdf2Tab,
	)

	window.SetContent(tabs)
	window.Resize(fyne.NewSize(800, 600))
	window.CenterOnScreen()

	window.ShowAndRun()
}

package gui

import (
	"encoding/hex"
	"fmt"
	"zpik-nal4/crypto"
	"zpik-nal4/models"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

func CreatePasswordTab(window fyne.Window) fyne.CanvasObject {
	passwordEntry := widget.NewEntry()
	passwordEntry.SetPlaceHolder("Enter password...")

	saltEntry := widget.NewEntry()
	saltEntry.SetPlaceHolder("Enter salt (or generate random)...")

	hashOutput := widget.NewLabel("Hash will appear here...")
	hashOutput.Wrapping = fyne.TextWrapBreak
	hashOutput.TextStyle = fyne.TextStyle{Monospace: true}

	// Store the last computed values for saving
	var lastPassword, lastSalt, lastHash []byte

	generateSaltBtn := widget.NewButton("Generate Random Salt", func() {
		salt, err := crypto.GenerateRandomBytes(32)
		if err != nil {
			dialog.ShowError(err, window)
			return
		}
		saltEntry.SetText(hex.EncodeToString(salt))
	})

	calculateBtn := widget.NewButton("Calculate Hash", func() {
		password := []byte(passwordEntry.Text)
		salt := []byte(saltEntry.Text)

		if len(password) == 0 {
			dialog.ShowError(fmt.Errorf("password cannot be empty"), window)
			return
		}

		hash := crypto.HashPasswordWithSalt(password, salt)

		lastPassword = password
		lastSalt = salt
		lastHash = hash

		hashOutput.SetText(hex.EncodeToString(hash))
	})

	saveBtn := widget.NewButton("Save to JSON", func() {
		if lastHash == nil {
			dialog.ShowError(fmt.Errorf("no hash to save - calculate first"), window)
			return
		}

		fileDialog := dialog.NewFileSave(func(writer fyne.URIWriteCloser, err error) {
			if err != nil {
				dialog.ShowError(err, window)
				return
			}
			if writer == nil {
				return // User cancelled
			}
			defer writer.Close()

			err = models.SavePasswordHashResult(writer.URI().Path(), lastPassword, lastSalt, lastHash)
			if err != nil {
				dialog.ShowError(err, window)
				return
			}

			dialog.ShowInformation("Success", "Hash saved successfully!", window)
		}, window)

		fileDialog.SetFileName("password_hash.json")
		fileDialog.Show()
	})

	form := container.NewVBox(
		widget.NewLabel("Password Hashing with SHA-512 and Salt"),
		widget.NewSeparator(),
		widget.NewForm(
			widget.NewFormItem("Password:", passwordEntry),
			widget.NewFormItem("Salt:", container.NewBorder(nil, nil, nil, generateSaltBtn, saltEntry)),
		),
		calculateBtn,
		widget.NewSeparator(),
		widget.NewLabel("Hash Output (Hexadecimal):"),
		hashOutput,
		saveBtn,
	)

	return form
}

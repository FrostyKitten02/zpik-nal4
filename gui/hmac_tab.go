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

func CreateHMACTab(window fyne.Window) fyne.CanvasObject {
	// Input fields
	messageEntry := widget.NewMultiLineEntry()
	messageEntry.SetPlaceHolder("Enter message...")
	messageEntry.Wrapping = fyne.TextWrapWord
	messageEntry.SetMinRowsVisible(8)

	keyEntry := widget.NewEntry()
	keyEntry.SetPlaceHolder("Enter key (or generate random)...")

	// Output field - using Label for read-only display
	hmacOutput := widget.NewLabel("HMAC will appear here...")
	hmacOutput.Wrapping = fyne.TextWrapBreak
	hmacOutput.TextStyle = fyne.TextStyle{Monospace: true}

	// Store the last computed values for saving
	var lastMessage, lastKey, lastHMAC []byte

	generateKeyBtn := widget.NewButton("Generate Random Key", func() {
		key, err := crypto.GenerateRandomBytes(32)
		if err != nil {
			dialog.ShowError(err, window)
			return
		}
		keyEntry.SetText(hex.EncodeToString(key))
	})

	calculateBtn := widget.NewButton("Calculate HMAC", func() {
		message := []byte(messageEntry.Text)
		key := []byte(keyEntry.Text)

		if len(message) == 0 {
			dialog.ShowError(fmt.Errorf("message cannot be empty"), window)
			return
		}

		if len(key) == 0 {
			dialog.ShowError(fmt.Errorf("key cannot be empty"), window)
			return
		}

		hmac := crypto.HMAC(key, message)

		// Store for saving
		lastMessage = message
		lastKey = key
		lastHMAC = hmac

		// Display result in hexadecimal
		hmacOutput.SetText(hex.EncodeToString(hmac))
	})

	saveBtn := widget.NewButton("Save to JSON", func() {
		if lastHMAC == nil {
			dialog.ShowError(fmt.Errorf("no HMAC to save - calculate first"), window)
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

			// Save to JSON
			err = models.SaveHMACResult(writer.URI().Path(), lastMessage, lastKey, lastHMAC)
			if err != nil {
				dialog.ShowError(err, window)
				return
			}

			dialog.ShowInformation("Success", "HMAC saved successfully!", window)
		}, window)

		fileDialog.SetFileName("hmac_result.json")
		fileDialog.Show()
	})

	form := container.NewVBox(
		widget.NewLabel("HMAC-SHA512 Message Authentication Code"),
		widget.NewSeparator(),
		widget.NewLabel("Message:"),
		messageEntry,
		widget.NewForm(
			widget.NewFormItem("Key:", container.NewBorder(nil, nil, nil, generateKeyBtn, keyEntry)),
		),
		calculateBtn,
		widget.NewSeparator(),
		widget.NewLabel("HMAC Output (Hexadecimal):"),
		hmacOutput,
		saveBtn,
	)

	return form
}

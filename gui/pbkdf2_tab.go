package gui

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"time"
	"zpik-nal4/crypto"
	"zpik-nal4/models"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

func CreatePBKDF2Tab(window fyne.Window) fyne.CanvasObject {
	passwordEntry := widget.NewEntry()
	passwordEntry.SetPlaceHolder("Enter password...")

	saltEntry := widget.NewEntry()
	saltEntry.SetPlaceHolder("Enter salt (or generate random)...")

	iterationsEntry := widget.NewEntry()
	iterationsEntry.SetText("100000")
	iterationsEntry.SetPlaceHolder("Number of iterations")

	keyLengthEntry := widget.NewEntry()
	keyLengthEntry.SetText("32")
	keyLengthEntry.SetPlaceHolder("Key length in bytes")

	keyOutput := widget.NewLabel("Derived key will appear here...")
	keyOutput.Wrapping = fyne.TextWrapBreak
	keyOutput.TextStyle = fyne.TextStyle{Monospace: true}

	timeLabel := widget.NewLabel("Computation time: -")

	var lastPassword, lastSalt, lastDerivedKey []byte
	var lastIterations, lastKeyLength int
	var lastComputationTime time.Duration

	generateSaltBtn := widget.NewButton("Generate Random Salt", func() {
		salt, err := crypto.GenerateRandomBytes(32)
		if err != nil {
			dialog.ShowError(err, window)
			return
		}
		saltEntry.SetText(hex.EncodeToString(salt))
	})

	deriveBtn := widget.NewButton("Derive Key", func() {
		password := []byte(passwordEntry.Text)
		salt := []byte(saltEntry.Text)

		if len(password) == 0 {
			dialog.ShowError(fmt.Errorf("password cannot be empty"), window)
			return
		}

		iterations, err := strconv.Atoi(iterationsEntry.Text)
		if err != nil || iterations < 1 {
			dialog.ShowError(fmt.Errorf("invalid iterations: must be a positive integer"), window)
			return
		}

		keyLength, err := strconv.Atoi(keyLengthEntry.Text)
		if err != nil || keyLength < 1 {
			dialog.ShowError(fmt.Errorf("invalid key length: must be a positive integer"), window)
			return
		}

		progressDialog := dialog.NewCustomWithoutButtons("Computing",
			widget.NewLabel("Deriving key, please wait..."), window)
		progressDialog.Show()

		// Compute PBKDF2 in a goroutine to keep UI responsive
		go func() {
			startTime := time.Now()
			derivedKey := crypto.PBKDF2(password, salt, iterations, keyLength)
			computationTime := time.Since(startTime)

			lastPassword = password
			lastSalt = salt
			lastDerivedKey = derivedKey
			lastIterations = iterations
			lastKeyLength = keyLength
			lastComputationTime = computationTime

			keyOutput.SetText(hex.EncodeToString(derivedKey))
			timeLabel.SetText(fmt.Sprintf("Computation time: %v", computationTime))
			progressDialog.Hide()
		}()
	})

	saveBtn := widget.NewButton("Save to JSON", func() {
		if lastDerivedKey == nil {
			dialog.ShowError(fmt.Errorf("no key to save - derive first"), window)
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
			err = models.SavePBKDF2Result(writer.URI().Path(), lastPassword, lastSalt,
				lastDerivedKey, lastIterations, lastKeyLength, lastComputationTime)
			if err != nil {
				dialog.ShowError(err, window)
				return
			}

			dialog.ShowInformation("Success", "Key saved successfully!", window)
		}, window)

		fileDialog.SetFileName("pbkdf2_key.json")
		fileDialog.Show()
	})

	form := container.NewVBox(
		widget.NewLabel("PBKDF2 Key Derivation with HMAC-SHA512"),
		widget.NewSeparator(),
		widget.NewForm(
			widget.NewFormItem("Password:", passwordEntry),
			widget.NewFormItem("Salt:", container.NewBorder(nil, nil, nil, generateSaltBtn, saltEntry)),
			widget.NewFormItem("Iterations:", iterationsEntry),
			widget.NewFormItem("Key Length (bytes):", keyLengthEntry),
		),
		deriveBtn,
		widget.NewSeparator(),
		widget.NewLabel("Derived Key Output (Hexadecimal):"),
		keyOutput,
		timeLabel,
		saveBtn,
	)

	return form
}

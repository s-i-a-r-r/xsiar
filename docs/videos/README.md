# Desktop guide transcripts

[Back to XSIAR](../../README.md) · [Getting started](../../START-HERE.md) · [Key management](../KEY_MANAGEMENT.md)

Each walkthrough is silent and captioned. These examples use temporary files and three local passphrases on XSIAR 0.8.0. Never share a passphrase, PIN or private key.

## 1. Set up three keys

[Video](XSIAR-01-Set-up-keys.mp4) · [Subtitle file](XSIAR-01-Set-up-keys.srt)

- **00:00** Open Set up keys. Choose 2 to 32 holders. Every holder must be able to unlock their key.
- **00:05** Choose an empty private folder for the signer and three recipients.
- **00:09** Leave Local passphrase selected for each holder. This needs no security key or external account.
- **00:13** Set expiry for each holder. Expiry limits new use. Old files still need every key.
- **00:18** Click Create keys. Choose a signing passphrase, confirm it, then enter it again.
- **00:22** Each holder should enter and confirm a different passphrase in private.
- **00:25** Share the .xpk public files. Keep each .xsk private. Losing any required key locks the data permanently.

## 2. Protect a file

[Video](XSIAR-02-Protect-a-file.mp4) · [Subtitle file](XSIAR-02-Protect-a-file.srt)

- **00:00** Open Protect a file. This example continues in the same session after key setup.
- **00:04** Browse to the input file. Review the suggested .xs3 destination. The original stays readable.
- **00:08** Choose the private .xsign signing key. Keep it with the person signing the file.
- **00:12** Select each .xpk file. Use Add for other folders. Choose the same cipher you used during key setup.
- **00:18** If you add context, keep the exact text. An extra file passphrase will also be required to open the file.
- **00:24** Click Protect file. Check that every holder can unlock their key before you continue.
- **00:28** There is no recovery. Choose OK only if you accept that risk, then enter the signing passphrase.
- **00:33** The encrypted copy is ready. Verify and reopen it before relying on the new file.

## 3. Verify and open

[Video](XSIAR-03-Verify-and-open.mp4) · [Subtitle file](XSIAR-03-Verify-and-open.srt)

- **00:00** Open Verify a file. Choose Verify both signatures and select the .xs3 file.
- **00:03** Use a signer .xverify file you confirmed independently. Enter the original context if one was used.
- **00:08** Click Run check. The signature result shows how many recipient keys you need.
- **00:12** To check the contents, choose Compare decrypted bytes with original and select the original file.
- **00:17** Choose all matching .xsk files and run the check. Each holder must unlock their key.
- **00:21** A match means the decrypted bytes are identical to the original file.
- **00:25** Choose Open a file. Select the packet, a fresh output name, the trusted signer and every holder file.
- **00:30** Enter the original context, then click Open file. If you set an extra passphrase, enter it when prompted.
- **00:36** Open the saved copy in its usual application. Keep the original until you have checked the copy.

## 4. Migrate an export

[Video](XSIAR-04-Migrate-an-export.mp4) · [Subtitle file](XSIAR-04-Migrate-an-export.srt)

- **00:00** Use a local file you are authorized to export. Keep the original software and credentials.
- **00:04** Open Migrate a copy. Select the exported file and choose a fresh .xs3 destination.
- **00:08** Choose Exported file or key for an exact copy. An exported SSH key stays an SSH key.
- **00:13** Select the signing key and every new public .xpk file. Match the cipher to your key setup.
- **00:18** Select all corresponding .xsk files. XSIAR needs them to reopen and check the new copy.
- **00:23** Click Migrate and verify. Read the warning, then complete the signing and holder prompts.
- **00:27** The new packet matched the export. This process does not change your login or replace a device passkey.

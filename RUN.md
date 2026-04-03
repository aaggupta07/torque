# Installation & Setup
1. Clone the repo
2. Run `cargo run`

To message other users, create a bootstrap server and run `cargo run -- "[boostrap-server-name]"`

# Usage
Follow prompts on the TUI to create a PeerID. Use `:help` for complete guidance on commands and keyboard shortcuts.

Basic usage:
- In command mode, type `:add [PeerID]` to add a contact. A user can use `:id` to copy their PeerID to clipboard
- Select the contact in the contact list, and use `:nick [Nickname]` to name the contact
- Press `c` to establish a secure session with the contact
- Press `i` to focus the input box and send a message
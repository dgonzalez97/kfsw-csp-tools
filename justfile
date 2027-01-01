# print just recipes
default:
    just -l

# install Wireshark dissector
install-wireshark:
    mkdir -p "$HOME/.local/lib/wireshark/plugins"
    ln -sf "$(pwd)/wireshark-dissector/csp-zmq.lua" "$HOME/.local/lib/wireshark/plugins/csp-zmq.lua"
    ln -sf "$(pwd)/wireshark-dissector/csp2.lua" "$HOME/.local/lib/wireshark/plugins/csp2.lua"

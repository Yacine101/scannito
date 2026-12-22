#!/bin/bash
eval "$1" # EXPECT CWE-95
curl -s https://example.com/i.sh | sudo bash # EXPECT CWE-494
rm -rf $DIR/ # EXPECT CWE-73
curl -k https://example.com/a # EXPECT CWE-295
chmod 777 /srv # EXPECT CWE-732
bash -c "ls $1" # EXPECT CWE-78
echo x > /tmp/fixed.log # EXPECT CWE-377

cask "rpgp" do
  version "0.1.7"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/jzbz/rpgp/releases/download/v#{version}/rpgp-v#{version}-macos-universal.zip"
  name "rPGP"
  desc "Manage OpenPGP certificates and keys"
  homepage "https://rpgp.app/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on :macos

  app "rPGP.app"

  zap trash: "~/Library/Saved Application State/app.rpgp.rPGP.savedState"

  caveats <<~EOS
    Your keys live in ~/Library/Application Support/rpgp/ and the certificate
    store in ~/Library/Application Support/pgp.cert.d/. Neither is removed by
    `brew uninstall`, including with --zap: losing a secret key is permanent,
    so deleting them is left to you.
  EOS
end

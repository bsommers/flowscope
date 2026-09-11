# Homebrew formula for Flowscope
# Tap repository: nonontic/homebrew-tap or bsommers/homebrew-tap
class Flowscope < Formula
  desc "Sub-second interprocedural static application security testing (SAST) engine"
  homepage "https://github.com/bsommers/flowscope"
  version "0.4.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/bsommers/flowscope/releases/download/v#{version}/flowscope-v#{version}-aarch64-apple-darwin.tar.gz"
      # sha256 "REPLACE_WITH_SHA256"
    else
      url "https://github.com/bsommers/flowscope/releases/download/v#{version}/flowscope-v#{version}-x86_64-apple-darwin.tar.gz"
      # sha256 "REPLACE_WITH_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/bsommers/flowscope/releases/download/v#{version}/flowscope-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      # sha256 "REPLACE_WITH_SHA256"
    else
      url "https://github.com/bsommers/flowscope/releases/download/v#{version}/flowscope-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      # sha256 "REPLACE_WITH_SHA256"
    end
  end

  def install
    bin.install "flowscope"
    pkgshare.install Dir["rules"] if Dir.exist?("rules")
  end

  test do
    assert_match "flowscope #{version}", shell_output("#{bin}/flowscope --version")
  end
end

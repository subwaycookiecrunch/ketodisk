class Ketodisk < Formula
  desc "Reclaim APFS storage with lossless compression and cloning"
  homepage "https://github.com/subwaycookiecrunch/ketodisk"
  url "https://github.com/subwaycookiecrunch/ketodisk/releases/download/v0.1.0/ketodisk-v0.1.0-source.tar.gz"
  # Add the source archive checksum from SHA256SUMS when v0.1.0 is published.
  version "0.1.0"
  license "MIT"

  livecheck do
    url :homepage
    regex(/^v?(\d+(?:\.\d+)+)$/i)
  end

  depends_on "rust" => :build
  depends_on :macos

  if method_defined?(:std_cargo_fetch_args)
    deny_network_access!

    def fetch
      system "cargo", "fetch", *std_cargo_fetch_args
    end
  end

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    assert_equal "ketodisk #{version}\n", shell_output("#{bin}/ketodisk --version")
    (testpath/"fixture.txt").write("ketodisk fixture\n")
    assert_match "Logical size        17 bytes", shell_output("#{bin}/ketodisk inspect fixture.txt")
  end
end

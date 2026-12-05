class Itr < Formula
  desc "Inspectable integrity-first relay for files, streams, and reviewed reports"
  homepage "https://github.com/Hritik-Vashishth/ITR"
  url "https://github.com/Hritik-Vashishth/ITR/archive/6f5f2bec0b2045abd02b12ba63f431129018c735.zip"
  version "0.3.0-rc1"
  sha256 "2e3a7d3e9f69193ab50ea68a0894e8eb4b7d172b4a083b56ded8002e6b7a2fc6"
  license "MIT"

  depends_on "python@3.13"

  def install
    python = Formula["python@3.13"].opt_bin/"python3.13"
    system python, "build.py", "itr.pyz"
    libexec.install "itr.pyz"
    (bin/"itr").write <<~SH
      #!/bin/sh
      exec "#{python}" "#{libexec}/itr.pyz" "$@"
    SH
    chmod 0755, bin/"itr"
  end

  def caveats
    <<~EOS
      Local file and stream relays need no account.
      Private GitHub issue delivery requires GitHub CLI and authentication:
        brew install gh
        gh auth login --hostname github.com
      Always review data before remote delivery.
    EOS
  end

  test do
    payload = "ITR Homebrew smoke test\n"
    (testpath/"input.txt").write payload
    system bin/"itr", "relay", "--source", "file:#{testpath}/input.txt",
           "--destination", "file:#{testpath}/output.txt", "--directory", testpath/"state"
    assert_equal payload, (testpath/"output.txt").read
    assert_match "relay", shell_output("#{bin}/itr --help")
  end
end

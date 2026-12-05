defmodule CsbSolution.MixProject do
  use Mix.Project
  def project, do: [app: :csb_solution, version: "1.0.0", elixir: "~> 1.17", deps_path: System.get_env("CSB_DEPS_PATH", "deps"), deps: [{:argon2_elixir, "== 4.1.0"}, {:bcrypt_elixir, "== 3.2.0"}, {:plug_crypto, "== 2.1.0"}, {:jose, "== 1.11.10"}, {:x509, "== 0.8.9"}]]
  def application, do: [extra_applications: [:crypto, :public_key, :ssl]]
end

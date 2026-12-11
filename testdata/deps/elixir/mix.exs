defmodule Demo.MixProject do
  use Mix.Project

  defp deps do
    [
      {:phoenix, "~> 1.8"},
      {:joken, "~> 2.6"},
      # {:enacl, "~> 1.2"}
      {:jose, github: "potatosalad/erlang-jose", tag: "1.11.12"}
    ]
  end
end

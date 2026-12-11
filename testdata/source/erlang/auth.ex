defmodule Demo.Auth do
  # :crypto.hash(:md5, x) in a comment is not a finding
  @moduledoc """
      iex> :crypto.hash(:sha, "x")
  """
  def demo(data) do
    map = %{etag: :crypto.hash(:md5, data)}
    key = :public_key.generate_key({:rsa, 3072, 65537})
    signer = Joken.Signer.create("RS256", %{"pem" => key})
    opts = [versions: [:"tlsv1.2"]]
    secret = :crypto.strong_rand_bytes(32)
    api_token = Enum.random(1..999_999)
    {map, signer, opts, secret, api_token, :crypto.hash(:sha512, data)}
  end
end

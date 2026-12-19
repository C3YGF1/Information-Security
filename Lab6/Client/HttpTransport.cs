using System.Net.Http.Headers;
using System.Security.Cryptography;

internal sealed class HttpTransport : IDisposable
{
    public const string Url = "http://127.0.0.1:80/service.lab6";
    private readonly HttpClient client = new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseProxy = false
    }) { Timeout = TimeSpan.FromSeconds(15) };
    private readonly string session = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    public Message Exchange(Message message)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Url);
        request.Headers.Add("X-Lab-Session", session);
        request.Content = new ByteArrayContent(Protocol.Encode(message));
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var response = client.Send(request, HttpCompletionOption.ResponseHeadersRead);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentType?.MediaType != "application/octet-stream")
            throw new InvalidDataException("Некоректний тип HTTP-відповіді.");
        using Stream input = response.Content.ReadAsStream();
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[4096];
        int n;
        while ((n = input.Read(chunk)) > 0)
        {
            if (buffer.Length + n > Protocol.MaxPacketSize)
                throw new InvalidDataException("Відповідь надто велика.");
            buffer.Write(chunk, 0, n);
        }
        Message reply = Protocol.Decode(buffer.ToArray());
        Console.WriteLine($"HTTP {(int)response.StatusCode}: {message.Command} -> {reply.Command}");
        return reply;
    }

    public void Dispose() => client.Dispose();
}

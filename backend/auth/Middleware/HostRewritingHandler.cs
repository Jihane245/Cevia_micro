namespace AuthService.Middleware;
public class HostRewritingHandler : DelegatingHandler
{
    private readonly string _externalHost;
    private readonly string _internalHost;

    public HostRewritingHandler(string externalHost, string internalHost)
    {
        _externalHost = externalHost;
        _internalHost = internalHost;
        InnerHandler  = new HttpClientHandler();
    }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        if (request.RequestUri != null)
        {
            var url = request.RequestUri.ToString();
            if (url.Contains(_externalHost))
                request.RequestUri = new Uri(url.Replace(_externalHost, _internalHost));
        }
        return base.SendAsync(request, cancellationToken);
    }
}
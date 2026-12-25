using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using CefSharp;
using CefSharp.Handler;

namespace Project_127.Auth
{
    class CEFResourceHandler : ResourceRequestHandler
    {
        /*protected override bool OnResourceResponse(IWebBrowser browserControl, IBrowser browser, IFrame frame, IRequest request, IResponse response)
        {
            HelperClasses.Logger.Log(request.Url);
            return false;
        }*/

        private static HttpClient httpClient = new HttpClient();

        protected override IResourceHandler GetResourceHandler(IWebBrowser chromiumWebBrowser, IBrowser browser, IFrame frame, IRequest request)
        {
            
            // Download the JS
            var req = new HttpRequestMessage
            {
                RequestUri = new Uri(request.Url),
                Method = HttpMethod.Get,
            };
            var res = httpClient.SendAsync(req).Result.Content.ReadAsStringAsync().Result;
            var modRes = Regex.Replace(res, @"(t.isDlcTitleInfoSupported=function\(e\)\{)", "$1return false;");
            // since we cant mod the response...
            //System.Windows.MessageBox.Show(modRes.Length.ToString());
            Task.Delay(5000);
            frame.ExecuteJavaScriptAsync(modRes, request.Url, 0);
            //frame.ExecuteJavaScriptAsync("alert(\"fired\");");
            // this intentionally errors. (CORS issue)
            return ResourceHandler.FromString("/*edited*/", mimeType: Cef.GetMimeType("js"));
        }
    }
    public class CEFRequestHandler : RequestHandler
    {
        private static bool IsAllowedNavigationUrl(string url)
        {
            if (String.IsNullOrEmpty(url))
            {
                return false;
            }
            if (url.StartsWith("about:", StringComparison.OrdinalIgnoreCase)
                || url.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri) || uri.Scheme != Uri.UriSchemeHttps)
            {
                return false;
            }
            return String.Equals(uri.Host, "rgl.rockstargames.com", StringComparison.OrdinalIgnoreCase)
                || String.Equals(uri.Host, "captive.apple.com", StringComparison.OrdinalIgnoreCase);
        }

        protected override bool OnBeforeBrowse(IWebBrowser chromiumWebBrowser, IBrowser browser, IFrame frame, IRequest request, bool userGesture, bool isRedirect)
        {
            if (request != null && !IsAllowedNavigationUrl(request.Url))
            {
                HelperClasses.Logger.Log("Blocked CEF navigation to untrusted URL.", true, 0);
                return true;
            }
            return false;
        }

        protected override bool OnOpenUrlFromTab(IWebBrowser chromiumWebBrowser, IBrowser browser, IFrame frame, string targetUrl, WindowOpenDisposition targetDisposition, bool userGesture)
        {
            if (!IsAllowedNavigationUrl(targetUrl))
            {
                HelperClasses.Logger.Log("Blocked CEF tab navigation to untrusted URL.", true, 0);
                return true;
            }
            return false;
        }

        protected override IResourceRequestHandler GetResourceRequestHandler(IWebBrowser chromiumWebBrowser, IBrowser browser, IFrame frame, IRequest request, bool isNavigation, bool isDownload, string requestInitiator, ref bool disableDefaultHandling)
        {
            //HelperClasses.Logger.Log("In GetResourceRequestHandler : " + request.Url);
            return null;
            //gamedownloads\.rockstargames\.com\/mtl\/ext\/mtl\/.+\/js\/build\/launcher\.[\da-f]+\.js
            //Only intercept specific Url
            var pattern = @"gamedownloads\.rockstargames\.com\/mtl\/ext\/mtl\/.+\/js\/build\/launcher\.[\da-f]+\.js";
            if (Regex.Match(request.Url, pattern).Success)
            {
                return new CEFResourceHandler();
            }
            ///Default behaviour, url will be loaded normally.
            return null;
        }

    }
}

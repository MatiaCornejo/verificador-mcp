[ApiController]
[Route("patients")]
public class PatientsController : ControllerBase
{
    private const string ApiKey = "sk_live_51H8abcdefghijklmnopqrstuv";
    [HttpGet("{id}")]
    public IActionResult Show(long id) => Ok();
}

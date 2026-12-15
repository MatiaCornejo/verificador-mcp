[ApiController]
[Route("patients")]
public class PatientsController : ControllerBase
{
    [Authorize]
    [HttpGet("{id}")]
    public IActionResult Show(long id) => Ok();
}

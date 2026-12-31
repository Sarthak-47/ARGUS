"""Login and ownership checks in Spring, Laravel and Rails."""

from __future__ import annotations

from argus.scanner.api_routes import scan_api_routes


def scan(tmp_path, files: dict[str, str]) -> list[tuple[str, str, str]]:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return sorted((f.detector.split(":")[1], f.file.rsplit("/", 1)[-1], f.evidence) for f in scan_api_routes(tmp_path))


SPRING = """@RestController
@RequestMapping("/api/orders")
public class OrderController {
    @PreAuthorize("isAuthenticated()")
    @PostMapping
    public Order add(@RequestBody Order order) { return orderRepository.save(order); }

    @GetMapping("/{id}")
    public Order one(@PathVariable Long id, @AuthenticationPrincipal User user) { return orderRepository.findById(id); }

    @GetMapping("/mine/{id}")
    public Order mine(@PathVariable Long id, @AuthenticationPrincipal User user) {
        return orderRepository.findByIdAndOwner(id, user);
    }

    @DeleteMapping("/{id}")
    public void remove(@PathVariable Long id) { orderService.deleteOrder(id); }
}
"""


def test_spring(tmp_path):
    assert scan(tmp_path, {"OrderController.java": SPRING}) == [
        ("no-login", "OrderController.java", "DELETE /api/orders/{id}"),
        ("no-owner", "OrderController.java", "GET /api/orders/{id}")]


def test_spring_with_a_login_in_front_of_everything(tmp_path):
    config = "class Config { SecurityFilterChain chain(HttpSecurity http) { http.authorizeHttpRequests(a -> a.anyRequest().authenticated()); } }"
    assert "no-login" not in [k for k, *_ in scan(tmp_path, {"OrderController.java": SPRING, "Config.java": config})]


CONTROLLER = """<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
class NoteController extends Controller
{
    public function store(Request $request) { return Note::create($request->validated()); }
    public function show(Request $request, $id) { return Note::find($id); }
    public function destroy(Request $request, $id) { $request->user()->notes()->findOrFail($id)->delete(); }
    public function clear() { Note::query()->delete(); }
}
"""
ROUTES = """<?php
use Illuminate\\Support\\Facades\\Route;
Route::middleware('auth:sanctum')->prefix('v1')->group(function () {
    Route::post('/notes', [NoteController::class, 'store']);
    Route::get('/notes/{id}', [NoteController::class, 'show']);
    Route::delete('/notes/{id}', [NoteController::class, 'destroy']);
});
Route::delete('/notes', [NoteController::class, 'clear']);
"""


def test_laravel(tmp_path):
    files = {"routes/api.php": ROUTES, "app/Http/Controllers/NoteController.php": CONTROLLER}
    assert scan(tmp_path, files) == [
        ("no-login", "NoteController.php", "DELETE /notes"), ("no-owner", "NoteController.php", "GET /v1/notes/{id}")]


def test_laravel_guards_elsewhere(tmp_path):
    files = {"routes/api.php": ROUTES.replace("'clear']);", "'clear'])->middleware('auth');"),
             "app/Http/Controllers/NoteController.php": CONTROLLER.replace("Note::find($id)", "$this->authorize('view', Note::find($id))")}
    assert scan(tmp_path, files) == []


APPLICATION = "class ApplicationController < ActionController::Base\n  def require_login\n    redirect_to login_path unless current_user\n  end\nend\n"
MESSAGES = """class MessagesController < ApplicationController
  before_action :require_login, except: [:destroy]
  before_action :set_message, only: [:show]

  def show
  end

  def create
    Message.create(message_params)
  end

  def update
    current_user.messages.find(params[:id]).update(message_params)
  end

  def destroy
    Message.find(params[:id]).destroy
  end

  private

  def set_message
    @message = Message.find(params[:id])
  end

  def message_params
    params.require(:message).permit(:text)
  end
end
"""


def test_rails(tmp_path):
    files = {"app/controllers/application_controller.rb": APPLICATION, "app/controllers/messages_controller.rb": MESSAGES}
    assert scan(tmp_path, files) == [
        ("no-login", "messages_controller.rb", "DELETE /messages/:id"), ("no-owner", "messages_controller.rb", "GET /messages/:id")]


def test_rails_login_from_the_parent_or_a_concern(tmp_path):
    parent = APPLICATION.replace("Base\n", "Base\n  include Authentication\n")
    concern = "module Authentication\n  included do\n    before_action :require_authentication\n  end\n  def require_authentication\n    resume_session\n  end\nend\n"
    files = {"app/controllers/application_controller.rb": parent, "app/controllers/concerns/authentication.rb": concern,
             "app/controllers/messages_controller.rb": MESSAGES.replace("  before_action :require_login, except: [:destroy]\n", "")}
    assert "no-login" not in [k for k, *_ in scan(tmp_path, files)]


def test_rails_controllers_built_on_something_unknown_are_left_out(tmp_path):
    files = {"app/controllers/messages_controller.rb": MESSAGES.replace("ApplicationController", "Admin::GemController")}
    assert scan(tmp_path, files) == []
